package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"

	"github.com/sergiught/auth0-mock/internal/matches"
)

type slotKey struct{}

// slot carries the Management API verdict from the handlers back to the
// recording middleware.
type slot struct {
	mu            sync.Mutex
	outcome       string
	expectationID string
	nearMisses    []matches.NearMiss
}

func withSlot(ctx context.Context) (context.Context, *slot) {
	s := &slot{}

	return context.WithValue(ctx, slotKey{}, s), s
}

// MarkOutcome records how the mock resolved a Management API call. It is a
// no-op when ctx carries no traffic slot.
func MarkOutcome(ctx context.Context, outcome, expectationID string, nearMisses []matches.NearMiss) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.expectationID, s.nearMisses = outcome, expectationID, nearMisses
		s.mu.Unlock()
	}
}

// underField reports whether field is root or a path below it.
func underField(field, root string) bool {
	return field == root || strings.HasPrefix(field, root+".")
}

// redactNearMisses returns a deep copy of nm with request-derived Got and
// Want values masked. The journal shares the original slice, so it is
// never modified.
// Differences at or under query (when queryWithheld) or body (when bodyWithheld)
// are withheld whole, since their decoded fragments can hold secret text that
// names no sensitive key.
func redactNearMisses(nm []matches.NearMiss, queryWithheld, bodyWithheld bool) []matches.NearMiss {
	if nm == nil {
		return nil
	}

	out := make([]matches.NearMiss, len(nm))
	for i, n := range nm {
		out[i] = n
		if n.Differences == nil {
			continue
		}

		out[i].Differences = make([]matches.Difference, len(n.Differences))
		for j, d := range n.Differences {
			if (queryWithheld && underField(d.Field, "query")) ||
				(bodyWithheld && underField(d.Field, "body")) {
				if len(d.Want) > 0 {
					d.Want = jsonString(withheldBody)
				}

				if len(d.Got) > 0 {
					d.Got = jsonString(withheldBody)
				}
			} else {
				d.Want, d.Got = redactRaw(d.Field, d.Want), redactRaw(d.Field, d.Got)
			}
			d.Field = redactPathText(d.Field)
			out[i].Differences[j] = d
		}
	}

	return out
}

func redactRaw(field string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}

	for _, seg := range strings.Split(field, ".") {
		if isSensitive(seg) {
			return jsonString(matches.RedactedValue)
		}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if dec.Decode(&v) != nil {
		return jsonString(withheldBody)
	}

	if s, isString := v.(string); isString {
		// A string may be truncated JSON or form text; mask it like a body.
		if containsSensitive([]byte(s)) {
			innerDec := json.NewDecoder(strings.NewReader(s))
			innerDec.UseNumber()

			var inner any
			if innerDec.Decode(&inner) != nil || innerDec.More() {
				return jsonString(withheldBody)
			}

			return jsonString(string(marshalNoEscape(withholdSensitiveText(inner))))
		}

		return raw
	}

	return marshalNoEscape(withholdSensitiveText(v))
}

// withholdSensitiveText redacts v like redactJSONValue and also withholds any
// plain string, at any depth, that still names a sensitive field (a repeated
// query parameter arrives as an array of such strings).
func withholdSensitiveText(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if isSensitive(k) {
				t[k] = matches.RedactedValue
			} else {
				t[k] = withholdSensitiveText(val)
			}
		}
	case []any:
		for i := range t {
			t[i] = withholdSensitiveText(t[i])
		}
	case string:
		if !containsSensitive([]byte(t)) {
			return t
		}

		// JSON held in a string gets the same treatment, however deep.
		if trimmed := strings.TrimSpace(t); trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()

			var inner any
			if dec.Decode(&inner) == nil && !dec.More() {
				return string(marshalNoEscape(withholdSensitiveText(inner)))
			}
		}

		return withheldBody
	}

	return v
}

func (s *slot) get() (outcome, expectationID string, nearMisses []matches.NearMiss) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.outcome, s.expectationID, s.nearMisses
}

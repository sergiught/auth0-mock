package mgmtstore

import (
	"net/url"
	"strings"

	"github.com/sergiught/auth0-mock/internal/spec"
)

// selectFields returns the `fields` / `include_fields` selection of a
// request, or nil when op does not declare `fields` or the request sends
// none. It keeps the named top-level keys, or with include_fields=false
// drops them. Callers apply it after schema projection, so it never shows
// a key the projection hid.
func selectFields(op spec.Operation, q url.Values) func(Object) Object {
	if !declares(op, "fields") || q.Get("fields") == "" {
		return nil
	}
	named := map[string]bool{}
	for _, k := range strings.Split(q.Get("fields"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			named[k] = true
		}
	}
	keep := q.Get("include_fields") != "false"
	return func(o Object) Object {
		out := Object{}
		for k, v := range o {
			if named[k] == keep {
				out[k] = v
			}
		}
		return out
	}
}

// applyFields runs sel over every item of a paged body; a nil sel is a no-op.
func applyFields(page any, sel func(Object) Object) any {
	if sel == nil {
		return page
	}
	switch p := page.(type) {
	case []Object:
		for i, o := range p {
			p[i] = sel(o)
		}
	case map[string]any:
		for k, v := range p {
			if items, ok := v.([]Object); ok {
				for i, o := range items {
					items[i] = sel(o)
				}
				p[k] = items
			}
		}
	}
	return page
}

package admin0

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// decodeStrict decodes the JSON object in the body of r into v. It refuses
// unknown fields, and text after the object: a misplaced brace, as in
// {"path":"/x"},"times":1}, would otherwise drop the rest without a word.
// It returns io.EOF for an empty body.
func decodeStrict(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

package web

import (
	"encoding/base64"
	"encoding/json"
)

// The user, group and profile forms carry, in a hidden field "shown", the
// fields as they showed them, so that a save writes only what was changed
// (store.UpdateUserForm, store.UpdateGroupForm, store.UpdateProfile). The
// field is not a secret and needs no integrity: whoever edits it can only
// make their own save write what they could write with a reloaded form.

// maxShown bounds the hidden field; a request body is smaller still.
const maxShown = 1 << 20

func encodeShown(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeShown reads the hidden field s into v; it reports false for a
// missing or malformed one, which the forms refuse like a stale form.
func decodeShown(s string, v any) bool {
	if s == "" || len(s) > maxShown {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

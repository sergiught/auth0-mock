package mgmtstore

import "crypto/subtle"

// ClientSecretOK reports whether secret may be presented at the token endpoint
// for clientID. Only clients the store holds, or held and lost since the last
// reset, are checked; any other id passes. A stored client with an empty or
// missing secret is refused, unless its token_endpoint_auth_method is none. A nil
// store passes everything.
func (s *Store) ClientSecretOK(clientID, secret string) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, gone := s.goneClients[clientID]; gone {
		return false
	}
	c := s.colls["/clients"]
	if c == nil {
		return true
	}
	o := c.objs[clientID]
	if o == nil {
		return true
	}
	if m, _ := o["token_endpoint_auth_method"].(string); m == "none" {
		return true
	}
	stored, _ := o["client_secret"].(string)
	if stored == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(secret)) == 1
}

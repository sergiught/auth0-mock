package mgmtstore

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
)

// externalStrategies maps each social or enterprise strategy to the isSocial
// of its identities.
var externalStrategies = map[string]bool{
	"ad": false, "adfs": false, "custom": false, "google-apps": false, "ip": false, "office365": false,
	"oidc": false, "okta": false, "pingfederate": false, "samlp": false, "sharepoint": false, "waad": false,

	"amazon": true, "apple": true, "asana": true, "atlassian": true, "auth0-oidc": true, "baidu": true,
	"bitbucket": true, "bitly": true, "box": true, "cloudflare-mcp": true, "daccount": true, "dropbox": true,
	"dwolla": true, "evernote": true, "evernote-sandbox": true, "exact": true, "facebook": true, "fitbit": true,
	"github": true, "gitlab": true, "google-oauth2": true, "hubspot-mcp": true, "instagram": true, "line": true,
	"linear-mcp": true, "linkedin": true, "notion-mcp": true, "oauth1": true, "oauth2": true, "paypal": true,
	"paypal-sandbox": true, "planningcenter": true, "salesforce": true, "salesforce-community": true,
	"salesforce-sandbox": true, "sentry-mcp": true, "shop": true, "shopify": true, "slack": true,
	"soundcloud": true, "thirtysevensignals": true, "twitter": true, "untappd": true, "vkontakte": true,
	"weibo": true, "windowslive": true, "wordpress": true, "yahoo": true, "yandex": true,
}

// ExternalConnection reports whether name is a social or enterprise
// connection, and its strategy. A stored connection's strategy decides; a name
// that isn't stored must itself be such a strategy. A nil store holds no
// connections.
func (s *Store) ExternalConnection(name string) (strategy string, ok bool) {
	strategy = name
	if s != nil {
		for _, c := range s.list("/connections") {
			if c["name"] == name {
				strategy, _ = c["strategy"].(string)
				break
			}
		}
	}
	if _, ok = externalStrategies[strategy]; !ok {
		return "", false
	}
	return strategy, true
}

// ExternalConnections returns the names of the stored social and enterprise
// connections, in stored order. A nil store has none.
func (s *Store) ExternalConnections() []string {
	if s == nil {
		return nil
	}
	var names []string
	for _, c := range s.list("/connections") {
		name, _ := c["name"].(string)
		strategy, _ := c["strategy"].(string)
		if _, ok := externalStrategies[strategy]; ok && name != "" {
			names = append(names, name)
		}
	}
	return names
}

// ExternalSubject returns the user_id of the user who logs in with email
// through connection. It is the same on every run.
func ExternalSubject(connection, strategy, email string) string {
	sum := sha256.Sum256([]byte(connection + "\x00" + strings.ToLower(strings.TrimSpace(email))))
	// 21 digits that never start with 0: modulo 9×10^20, plus 10^20.
	low := new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)
	n := new(big.Int).SetBytes(sum[:])
	n.Mod(n, new(big.Int).Mul(low, big.NewInt(9)))
	return strategy + "|" + n.Add(n, low).String()
}

// ExternalUser returns the user of connection with email, or else with the
// ExternalSubject id, and creates one when there is neither. A blocked user is
// returned like any other.
func (s *Store) ExternalUser(connection, strategy, email string) (LoginUser, error) {
	email = strings.TrimSpace(email)
	id := ExternalSubject(connection, strategy, email)
	if u, ok := s.findExternalUser(connection, email, id); ok {
		return u, nil
	}
	_, err := s.createUser(map[string]any{
		"user_id":        id,
		"connection":     connection,
		"email":          email,
		"email_verified": true,
		"identities": []any{map[string]any{
			"connection": connection,
			"provider":   strategy,
			"user_id":    strings.TrimPrefix(id, strategy+"|"),
			"isSocial":   externalStrategies[strategy],
		}},
	})
	// Look again even when the create failed: another login may have won.
	if u, ok := s.findExternalUser(connection, email, id); ok {
		return u, nil
	}
	// Nobody to find: the create clashed because another connection holds the
	// id, or the new user was deleted right away.
	if errors.Is(err, errConflict) || errors.Is(err, errUnique) || err == nil {
		err = ErrUserExists
	}
	return LoginUser{}, err
}

// findExternalUser finds the user of connection by email, ignoring case, or
// else by id.
func (s *Store) findExternalUser(connection, email, id string) (LoginUser, bool) {
	if s == nil {
		return LoginUser{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil {
		return LoginUser{}, false
	}
	for _, uid := range c.order {
		o := c.objs[uid]
		v, ok := o["email"].(string)
		if ok && connectionScope(o) == connection && strings.EqualFold(strings.TrimSpace(v), email) {
			return s.loginUser(uid, o), true
		}
	}
	if o := c.objs[id]; o != nil && connectionScope(o) == connection {
		return s.loginUser(id, o), true
	}
	return LoginUser{}, false
}

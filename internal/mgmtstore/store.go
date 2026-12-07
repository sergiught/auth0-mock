package mgmtstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// Object is a JSON object as decoded from a request body.
type Object = map[string]any

// MaxObjects is the most objects one collection holds.
const MaxObjects = 10000

const timeFormat = "2006-01-02T15:04:05.000Z"

var (
	errNotFound = errors.New("mgmtstore: not found")
	errConflict = errors.New("mgmtstore: already exists")
	errLimit    = errors.New("mgmtstore: collection is full")
	// ErrUnique is wrapped by *uniqueErr, which names the rule broken.
	errUnique = errors.New("mgmtstore: unique constraint")
)

// stamp says which timestamp fields a write sets.
type stamp struct{ created, updated bool }

type collection struct {
	order []string
	objs  map[string]Object
}

// Store is an in-memory, concurrency-safe object store.
type Store struct {
	mu       sync.Mutex
	engine   *Engine
	now      func() time.Time
	max      int
	colls    map[string]*collection
	settings map[string]Object
	// Secrets holds write-only values, user id to password, kept
	// outside the stored objects so no read path can return them.
	secrets map[string]string
	// Gens holds each stored user's generation, user id to value. A user gets
	// a new one every time it is created, so a credential recorded with an
	// older one no longer matches once the user is deleted or recreated.
	gens map[string]uint64
	// GoneClients holds ids of clients deleted since the last reset, so
	// the token endpoint keeps refusing them.
	goneClients map[string]struct{}
	// GoneLogins holds, per connection, the lower-cased email and username
	// of users deleted since the last reset, so their logins stay refused.
	goneLogins map[string]map[string]struct{}
	// LastGen is the last generation handed out. Clear and Load keep it, so
	// no generation is ever handed out twice.
	lastGen uint64
	// Links holds relation links, keyed by relKey.
	links map[string][]link
	// Callbacks of OnUserDelete are held here, run outside mu for each user removed.
	onUserDelete []func(userID string, gen uint64)
	// Log receives the store's debug lines and the seed entries Load skips;
	// Nop unless WithLogger sets it.
	log zerolog.Logger
	// Seeded holds organizations' enabled_connections a seed carries, linked
	// once every connection is loaded. Used only while loading.
	seeded []seededConns
}

// seededConns is one seed organization's enabled_connections.
type seededConns struct {
	org   string
	items []any
}

// NewStore returns an empty store that stamps times from now.
func (e *Engine) NewStore(now func() time.Time) *Store {
	return &Store{
		engine:      e,
		now:         now,
		max:         MaxObjects,
		colls:       map[string]*collection{},
		settings:    map[string]Object{},
		secrets:     map[string]string{},
		gens:        map[string]uint64{},
		goneClients: map[string]struct{}{},
		goneLogins:  map[string]map[string]struct{}{},
		links:       map[string][]link{},
		log:         zerolog.Nop(),
	}
}

// WithLogger sets the logger for the store's debug lines and returns s. Call
// it before the store serves requests.
func (s *Store) WithLogger(l zerolog.Logger) *Store {
	s.log = l
	return s
}

// Clear drops everything the store holds.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.colls = map[string]*collection{}
	s.gens = map[string]uint64{}
	s.goneClients = map[string]struct{}{}
	s.goneLogins = map[string]map[string]struct{}{}
	s.settings = map[string]Object{}
	s.secrets = map[string]string{}
	s.links = map[string][]link{}
}

// password returns the write-only password stored for user userID.
func (s *Store) password(userID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pw, ok := s.secrets[userID]
	return pw, ok
}

func (s *Store) stamp() string { return s.now().UTC().Format(timeFormat) }

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = deepCopy(x)
		}
		return m
	case []any:
		l := make([]any, len(t))
		for i, x := range t {
			l[i] = deepCopy(x)
		}
		return l
	default:
		return v
	}
}

func copyObject(o Object) Object {
	if o == nil {
		return nil
	}
	return deepCopy(o).(Object)
}

// parentRef names the parent item a child insert needs to still exist.
// The zero value means no parent.
type parentRef struct{ coll, id string }

func (s *Store) create(coll, idField string, obj Object, st stamp) (Object, error) {
	return s.insert(coll, idField, obj, st, false, parentRef{}, nil, nil)
}

// insert adds obj to coll. With keepStamps, a created_at or updated_at the
// object already carries is kept instead of overwritten.
func (s *Store) insert(coll, idField string, obj Object, st stamp, keepStamps bool, parent parentRef, unique []uniqueRule, secret *string) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insertLocked(coll, idField, obj, st, keepStamps, parent, unique, secret)
}

// assignGenLocked gives a user just stored in coll a new generation, one never
// handed out before by this store. Caller must hold s.mu.
func (s *Store) assignGenLocked(coll, id string) {
	if coll == "/users" {
		s.lastGen++
		s.gens[id] = s.lastGen
	}
}

// loginNames returns the trimmed email and username of user o, leaving out
// empty ones. Case is kept: tombstones match with strings.EqualFold, as the
// live-user lookup does.
func loginNames(o Object) []string {
	var names []string
	for _, field := range []string{"email", "username"} {
		v, _ := o[field].(string)
		if v = strings.TrimSpace(v); v != "" {
			names = append(names, v)
		}
	}
	return names
}

// tombstoneLocked records that o was deleted from coll, so the token endpoint
// and logins keep refusing it. Caller must hold s.mu.
func (s *Store) tombstoneLocked(coll, id string, o Object) {
	switch coll {
	case "/clients":
		s.goneClients[id] = struct{}{}
	case "/users":
		conn := connectionScope(o)
		for _, n := range loginNames(o) {
			if s.goneLogins[conn] == nil {
				s.goneLogins[conn] = map[string]struct{}{}
			}
			s.goneLogins[conn][n] = struct{}{}
		}
	}
}

// clearTombstonesLocked forgets that o was deleted from coll, now it is
// stored again, or updated to carry the names. Login names match with
// strings.EqualFold. Caller must hold s.mu.
func (s *Store) clearTombstonesLocked(coll, id string, o Object) {
	switch coll {
	case "/clients":
		delete(s.goneClients, id)
	case "/users":
		set := s.goneLogins[connectionScope(o)]
		for _, n := range loginNames(o) {
			for k := range set {
				if strings.EqualFold(k, n) {
					delete(set, k)
				}
			}
		}
	}
}

// insertLocked is insert for a caller already holding s.mu.
func (s *Store) insertLocked(coll, idField string, obj Object, st stamp, keepStamps bool, parent parentRef, unique []uniqueRule, secret *string) (Object, error) {
	if s.parentMissing(parent) {
		return nil, errNotFound
	}
	c := s.colls[coll]
	if c == nil {
		c = &collection{objs: map[string]Object{}}
		s.colls[coll] = c
	}
	if len(c.order) >= s.max {
		return nil, errLimit
	}
	o := copyObject(obj)
	if o == nil {
		o = Object{}
	}
	id, _ := o[idField].(string)
	if id == "" {
		id = newID()
		o[idField] = id
	}
	if _, dup := c.objs[id]; dup {
		return nil, errConflict
	}
	if r := c.clash(o, id, unique); r != nil {
		return nil, &uniqueErr{rule: r}
	}
	now := s.stamp()
	if _, has := o["created_at"]; st.created && (!keepStamps || !has) {
		o["created_at"] = now
	}
	if _, has := o["updated_at"]; st.updated && (!keepStamps || !has) {
		o["updated_at"] = now
	}
	c.objs[id] = o
	c.order = append(c.order, id)
	s.assignGenLocked(coll, id)
	s.clearTombstonesLocked(coll, id, o)
	if secret != nil {
		s.secrets[id] = *secret
	}
	return copyObject(o), nil
}

// parentMissing reports whether parent names an item that is not stored. A
// zero parent never is. The caller holds s.mu.
func (s *Store) parentMissing(parent parentRef) bool {
	if parent == (parentRef{}) {
		return false
	}
	pc := s.colls[parent.coll]
	return pc == nil || pc.objs[parent.id] == nil
}

// resolveAlt returns the id of the object in coll whose key equals val, or val
// itself when an object has that id or none matches.
func (s *Store) resolveAlt(coll, key, val string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil || c.objs[val] != nil {
		return val
	}
	for _, id := range c.order {
		if c.objs[id][key] == val {
			return id
		}
	}
	return val
}

// resolveAltParam swaps the item param for the id when it holds mt's alternate key.
func (s *Store) resolveAltParam(mt *mainType, route Route, coll string, params map[string]string) {
	if mt != nil && mt.altKey != "" && route.IDParam != "" {
		params[route.IDParam] = s.resolveAlt(coll, mt.altKey, params[route.IDParam])
	}
}

func (s *Store) get(coll, id string) (Object, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil {
		return nil, false
	}
	o, ok := c.objs[id]
	if !ok {
		return nil, false
	}
	return copyObject(o), true
}

func (s *Store) list(coll string) []Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil {
		return []Object{}
	}
	out := make([]Object, 0, len(c.order))
	for _, id := range c.order {
		out = append(out, copyObject(c.objs[id]))
	}
	return out
}

// findAll returns deep copies, in insertion order, of the collection's objects
// whose string field equals want, ignoring case.
func (s *Store) findAll(coll, field, want string) []Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Object{}
	c := s.colls[coll]
	if c == nil {
		return out
	}
	for _, id := range c.order {
		if v, ok := c.objs[id][field].(string); ok && strings.EqualFold(v, want) {
			out = append(out, copyObject(c.objs[id]))
		}
	}
	return out
}

// listWindow returns the collection's size and deep copies of only the items
// win picks for that size, in insertion order.
func (s *Store) listWindow(coll string, win func(n int) (start, end int)) (int, []Object) {
	return s.listMatching(coll, nil, nil, win)
}

// listMatching returns how many of the collection's objects m accepts and deep
// copies of only the window win picks from them. A nil m accepts everything; a
// nil less keeps insertion order, otherwise the sort is stable.
func (s *Store) listMatching(coll string, m matcher, less func(a, b Object) bool, win func(n int) (start, end int)) (int, []Object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil {
		start, end := win(0)
		return 0, make([]Object, 0, end-start)
	}
	hits := c.order
	if m != nil {
		hits = make([]string, 0, len(c.order))
		for _, id := range c.order {
			if m(c.objs[id]) {
				hits = append(hits, id)
			}
		}
	}
	if less != nil {
		hits = append([]string(nil), hits...)
		sort.SliceStable(hits, func(i, j int) bool { return less(c.objs[hits[i]], c.objs[hits[j]]) })
	}
	start, end := win(len(hits))
	out := make([]Object, 0, end-start)
	for _, id := range hits[start:end] {
		out = append(out, copyObject(c.objs[id]))
	}
	return len(hits), out
}

// patchKey applies one PATCH key to o. A key in mergeKeys whose old and new
// values are both objects merges one level deep, a null inside removing that
// entry; anything else replaces the value, null removing the key.
func patchKey(o Object, k string, v any, ws writeSchemas, mergeKeys map[string]bool) {
	if v == nil {
		delete(o, k)
		return
	}
	if nv, ok := v.(map[string]any); ok && mergeKeys[k] {
		merged := Object{}
		if old, ok := o[k].(map[string]any); ok {
			merged = copyObject(old)
		}
		for ik, iv := range nv {
			if iv == nil {
				delete(merged, ik)
			} else {
				merged[ik] = deepCopy(iv)
			}
		}
		o[k] = merged
		return
	}
	o[k] = deepCopy(ws.carry(k, o[k], v))
}

func (s *Store) merge(coll, id, idField string, patch Object, st stamp, ws writeSchemas, unique []uniqueRule, mergeKeys map[string]bool, secret *string) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil || c.objs[id] == nil {
		return nil, errNotFound
	}
	o := copyObject(c.objs[id])
	for k, v := range patch {
		if k == idField || k == "created_at" {
			continue
		}
		patchKey(o, k, v, ws, mergeKeys)
	}
	if st.updated {
		o["updated_at"] = s.stamp()
	}
	if r := c.clash(o, id, unique); r != nil {
		return nil, &uniqueErr{rule: r}
	}
	c.objs[id] = o
	s.clearTombstonesLocked(coll, id, o)
	if secret != nil {
		s.secrets[id] = *secret
	}
	return copyObject(o), nil
}

func (s *Store) replace(coll, id, idField string, obj Object, st stamp, unique []uniqueRule, secret *string) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil || c.objs[id] == nil {
		return nil, errNotFound
	}
	old := c.objs[id]
	o := copyObject(obj)
	if o == nil {
		o = Object{}
	}
	o[idField] = old[idField]
	delete(o, "created_at")
	if v, ok := old["created_at"]; ok {
		o["created_at"] = v
	}
	if st.updated {
		o["updated_at"] = s.stamp()
	}
	if r := c.clash(o, id, unique); r != nil {
		return nil, &uniqueErr{rule: r}
	}
	c.objs[id] = o
	s.clearTombstonesLocked(coll, id, o)
	if secret != nil {
		s.secrets[id] = *secret
	}
	return copyObject(o), nil
}

// UserGeneration returns the generation of the stored user id. It reports
// false when no user with that id is stored. The value is never 0.
func (s *Store) UserGeneration(id string) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.gens[id]
	return g, ok
}

// OnUserDelete registers fn to run after a user is removed, outside the
// store's lock, with the user's id and the generation it had. It only frees
// memory: a credential of a removed user fails its generation check anyway.
func (s *Store) OnUserDelete(fn func(userID string, gen uint64)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onUserDelete = append(s.onUserDelete, fn)
}

func (s *Store) remove(coll, id string) bool {
	var notify []func(string, uint64)
	var gen uint64
	defer func() { // Runs after the unlock below.
		for _, fn := range notify {
			fn(id, gen)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil {
		return false
	}
	if _, ok := c.objs[id]; !ok {
		return false
	}
	if coll == "/resource-servers" {
		identifier, _ := c.objs[id]["identifier"].(string)
		s.dropPermissionsOf(identifier)
	}
	s.tombstoneLocked(coll, id, c.objs[id])
	delete(c.objs, id)
	s.dropLinksTo(coll, id)
	if coll == "/users" {
		delete(s.secrets, id)
		gen = s.gens[id]
		delete(s.gens, id)
		notify = slices.Clone(s.onUserDelete)
	}
	for i, x := range c.order {
		if x == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	prefix := coll + "/" + url.PathEscape(id) + "/"
	for k := range s.colls {
		if strings.HasPrefix(k, prefix) && !s.engine.literalAt(k, segCount(coll)+1) {
			delete(s.colls, k)
		}
	}
	for k := range s.settings {
		if strings.HasPrefix(k, prefix) && !s.engine.literalAt(k, segCount(coll)+1) {
			delete(s.settings, k)
		}
	}
	return true
}

func (s *Store) getSettings(path string, initial Object) Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.settings[path]; ok {
		return copyObject(o)
	}
	return copyObject(initial)
}

func (s *Store) mergeSettings(path string, initial, patch Object, parent parentRef, ws writeSchemas) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parentMissing(parent) {
		return nil, errNotFound
	}
	cur, ok := s.settings[path]
	if !ok {
		cur = copyObject(initial)
		if cur == nil {
			cur = Object{}
		}
	}
	for k, v := range patch {
		if v == nil {
			delete(cur, k)
			continue
		}
		cur[k] = deepCopy(ws.carry(k, cur[k], v))
	}
	s.settings[path] = cur
	return copyObject(cur), nil
}

func (s *Store) replaceSettings(path string, obj Object, parent parentRef) (Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parentMissing(parent) {
		return nil, errNotFound
	}
	o := copyObject(obj)
	if o == nil {
		o = Object{}
	}
	s.settings[path] = o
	return copyObject(o), nil
}

func (s *Store) resetSettings(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.settings, path)
}

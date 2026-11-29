package mgmtstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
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
	// Deleted holds ids of users removed and not recreated since, oldest
	// first in deletedOrder (at most maxDeleted), so UserDeleted can tell a
	// request that raced a delete.
	deleted      map[string]struct{}
	deletedOrder []string
	// Links holds relation links, keyed by relKey.
	links map[string][]link
	// Callbacks of OnUserDelete are held here, run outside mu for each user removed.
	onUserDelete []func(userID string)
	// Seeded holds organizations' enabled_connections a seed carries, linked
	// once every connection is loaded. Used only while loading.
	seeded []seededConns
	// Log reports seed entries Load skips. The zero Logger is silent.
	log zerolog.Logger
}

// WithLogger sets where the store logs, including the seed entries Load skips.
func (s *Store) WithLogger(l zerolog.Logger) *Store { s.log = l; return s }

// seededConns is one seed organization's enabled_connections.
type seededConns struct {
	org   string
	items []any
}

// NewStore returns an empty store that stamps times from now.
func (e *Engine) NewStore(now func() time.Time) *Store {
	return &Store{
		engine:   e,
		now:      now,
		max:      MaxObjects,
		colls:    map[string]*collection{},
		settings: map[string]Object{},
		secrets:  map[string]string{},
		links:    map[string][]link{},
	}
}

// Clear drops everything the store holds.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.colls = map[string]*collection{}
	s.deleted, s.deletedOrder = nil, nil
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
	s.unmarkDeleted(coll, id)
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

// listWindow returns the collection's size and deep copies of only the items
// win picks for that size, in insertion order.
func (s *Store) listWindow(coll string, win func(n int) (start, end int)) (int, []Object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls[coll]
	if c == nil {
		start, end := win(0)
		return 0, make([]Object, 0, end-start)
	}
	start, end := win(len(c.order))
	out := make([]Object, 0, end-start)
	for _, id := range c.order[start:end] {
		out = append(out, copyObject(c.objs[id]))
	}
	return len(c.order), out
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
	if secret != nil {
		s.secrets[id] = *secret
	}
	return copyObject(o), nil
}

// maxDeleted bounds how many deleted user ids UserDeleted remembers.
const maxDeleted = 10000

// markDeleted records id as a deleted user. The caller holds s.mu, and
// marks before the OnUserDelete callbacks run, so a request that saved a
// credential for id either sees the mark or has it forgotten by them.
func (s *Store) markDeleted(id string) {
	if s.deleted == nil {
		s.deleted = map[string]struct{}{}
	}
	if _, ok := s.deleted[id]; ok {
		return
	}
	if len(s.deletedOrder) >= maxDeleted {
		delete(s.deleted, s.deletedOrder[0])
		s.deletedOrder = s.deletedOrder[1:]
	}
	s.deleted[id] = struct{}{}
	s.deletedOrder = append(s.deletedOrder, id)
}

// unmarkDeleted forgets that user id was deleted, when coll is the users
// collection. The caller holds s.mu.
func (s *Store) unmarkDeleted(coll, id string) {
	if _, ok := s.deleted[id]; !ok || coll != "/users" {
		return
	}
	delete(s.deleted, id)
	s.deletedOrder = slices.DeleteFunc(s.deletedOrder, func(x string) bool { return x == id })
}

// UserDeleted reports whether the user was stored and then deleted, and not
// created again since. Token issuance calls it after saving a credential, to
// catch a delete that ran between resolving the user and saving.
func (s *Store) UserDeleted(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.deleted[id]
	return ok
}

// OnUserDelete registers fn to run after a user is removed, outside the
// store's lock, with the user's id.
func (s *Store) OnUserDelete(fn func(userID string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onUserDelete = append(s.onUserDelete, fn)
}

func (s *Store) remove(coll, id string) bool {
	var notify []func(string)
	defer func() { // Runs after the unlock below.
		for _, fn := range notify {
			fn(id)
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
	delete(c.objs, id)
	s.dropLinksTo(coll, id)
	if coll == "/users" {
		delete(s.secrets, id)
		s.markDeleted(id)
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

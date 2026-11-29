package mgmtstore

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/sergiught/auth0-mock/internal/spec"
)

// relation is a many-to-many link between two collections, reachable
// through one or more spec paths.
type relation struct {
	Name  string // E.g. "user-roles".
	Paths []relPath
}

// relPath is one spec path that reads or writes a relation's links.
type relPath struct {
	Rel *relation
	// Template is the collection template without /api/v2, e.g.
	// "/users/{id}/roles".
	Template string
	// ItemParam is the item path param of a per-link item path
	// ("connectionId"); "" otherwise.
	ItemParam string
	// Owner is the collection the owner id lives in, e.g. "/users".
	Owner      string
	OwnerParam string // E.g. "id".
	// Target is the collection linked ids live in, e.g. "/roles"; ""
	// means permission pairs, which are never checked.
	Target  string
	BodyKey string // E.g. "roles".
	// Reverse says the owner is the link's b-end.
	Reverse bool
	// ScopeParam is an extra param scoping the link set, e.g. "id" (the
	// organization) on org member roles; "" means none.
	ScopeParam string
}

// relations is every relation the store keeps. Adding one is a row here.
var relations = wire([]*relation{
	{Name: "user-roles", Paths: []relPath{
		{Template: "/users/{id}/roles", Owner: "/users", OwnerParam: "id", Target: "/roles", BodyKey: "roles"},
		{Template: "/roles/{id}/users", Owner: "/roles", OwnerParam: "id", Target: "/users", BodyKey: "users", Reverse: true},
	}},
})

// wire points every path back at its relation.
func wire(rels []*relation) []*relation {
	for _, rel := range rels {
		for i := range rel.Paths {
			rel.Paths[i].Rel = rel
		}
	}
	return rels
}

// ends returns the collections of the link's a-end and b-end.
func (rel *relation) ends() (a, b string) {
	p := rel.Paths[0]
	if p.Reverse {
		return p.Target, p.Owner
	}
	return p.Owner, p.Target
}

// classifyRelations claims each method on a declared relation template.
func (e *Engine) classifyRelations(paths map[string]map[string]spec.Operation) {
	for _, rel := range relations {
		for i := range rel.Paths {
			rp := &rel.Paths[i]
			kinds := map[string]Kind{"GET": KindLinkList, "POST": KindLinkAdd, "DELETE": KindLinkRemove}
			if rp.ItemParam != "" {
				kinds = map[string]Kind{"GET": KindLinkRead, "PATCH": KindLinkUpdate, "DELETE": KindLinkDelete}
			}
			for method, kind := range kinds {
				if paths[rp.Template][method].Op != nil {
					e.set(method, rp.Template, Route{Kind: kind, Collection: rp.Template, Link: rp})
				}
			}
		}
	}
}

// link joins one a-end id to one b-end id.
type link struct {
	a, b   string
	fields Object //nolint:unused // carried by links with per-link fields, added with the relations that have them.
}

func relKey(rel *relation, scope string) string { return rel.Name + "\x00" + scope }

// addLinks adds ls to the link set, skipping links already there. Caller
// holds s.mu.
func (s *Store) addLinks(rel *relation, scope string, ls []link) {
	key := relKey(rel, scope)
	for _, l := range ls {
		if !hasLink(s.links[key], l) {
			s.links[key] = append(s.links[key], l)
		}
	}
}

func hasLink(ls []link, l link) bool {
	for _, x := range ls {
		if x.a == l.a && x.b == l.b {
			return true
		}
	}
	return false
}

// removeLinks removes ls from the link set. Caller holds s.mu.
func (s *Store) removeLinks(rel *relation, scope string, ls []link) {
	key := relKey(rel, scope)
	kept := s.links[key][:0]
	for _, x := range s.links[key] {
		if !hasLink(ls, x) {
			kept = append(kept, x)
		}
	}
	s.links[key] = kept
}

// linksOf returns the links owner has, in insertion order. Caller holds
// s.mu.
func (s *Store) linksOf(rel *relation, scope, owner string, reverse bool) []link {
	var out []link
	for _, l := range s.links[relKey(rel, scope)] {
		if (!reverse && l.a == owner) || (reverse && l.b == owner) {
			out = append(out, l)
		}
	}
	return out
}

// dropLinksTo removes every link, in any scope, that points at id in coll.
// Caller holds s.mu.
func (s *Store) dropLinksTo(coll, id string) {
	for _, rel := range relations {
		aColl, bColl := rel.ends()
		prefix := rel.Name + "\x00"
		for key, ls := range s.links {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			kept := ls[:0]
			for _, l := range ls {
				if (aColl != coll || l.a != id) && (bColl != coll || l.b != id) {
					kept = append(kept, l)
				}
			}
			s.links[key] = kept
		}
	}
}

// has reports whether coll holds id. Caller holds s.mu.
func (s *Store) has(coll, id string) bool {
	c := s.colls[coll]
	return c != nil && c.objs[id] != nil
}

// serveLink answers an operation on a relation path.
func (s *Store) serveLink(w http.ResponseWriter, r *http.Request, op spec.Operation, route Route, params map[string]string, body []byte) {
	rp := route.Link
	status, schema := successResponse(op.Op)

	switch route.Kind {
	case KindLinkList:
		s.serveLinkList(w, r, op, rp, params, status, schema)
	case KindLinkAdd, KindLinkRemove:
		s.serveLinkWrite(w, r, op, route, params, body, status, schema)
	default:
		notFound(w)
	}
}

// serveLinkList pages the objects linked to owner through the same pageList
// the collection lists use.
func (s *Store) serveLinkList(w http.ResponseWriter, r *http.Request, op spec.Operation, rp *relPath, params map[string]string, status int, schema *openapi3.SchemaRef) {
	owner, scope := params[rp.OwnerParam], params[rp.ScopeParam]
	if !s.hasObject(fill(rp.Owner, params), owner) {
		ownerType, _ := s.engine.mainTypeFor(rp.Owner)
		notFoundFor(w, ownerType)
		return
	}
	otherColl := fill(rp.Target, params)
	page, itemSchema, badFrom := pageList(op, r, listShapeOf(schema), func(win func(n int) (int, int)) (int, []Object) {
		s.mu.Lock()
		defer s.mu.Unlock()
		var found []Object
		if c := s.colls[otherColl]; c != nil {
			for _, l := range s.linksOf(rp.Rel, scope, owner, rp.Reverse) {
				id := l.b
				if rp.Reverse {
					id = l.a
				}
				if o := c.objs[id]; o != nil {
					found = append(found, o)
				}
			}
		}
		start, end := win(len(found))
		out := make([]Object, 0, end-start)
		for _, o := range found[start:end] {
			out = append(out, copyObject(o))
		}
		return len(found), out
	})
	if badFrom {
		badCursor(w)
		return
	}
	proj, _, _ := s.engine.schemas(rp.Target)
	writeJSON(w, status, schema, projectPage(page, itemSchema, proj))
}

// hasObject reports whether coll holds id.
func (s *Store) hasObject(coll, id string) bool {
	_, ok := s.get(coll, id)
	return ok
}

// serveLinkWrite adds or removes the links a request body names. An add
// links all of them or none: the first id with no stored object is the
// response's 404.
func (s *Store) serveLinkWrite(w http.ResponseWriter, r *http.Request, op spec.Operation, route Route, params map[string]string, body []byte, status int, schema *openapi3.SchemaRef) {
	rp := route.Link
	owner, scope := params[rp.OwnerParam], params[rp.ScopeParam]
	obj, ok := decodeBody(r, op, body)
	if !ok {
		badBody(w, notObjectMsg)
		return
	}
	ids, _ := obj[rp.BodyKey].([]any)
	var ls []link
	for _, v := range ids {
		id, _ := v.(string)
		l := link{a: owner, b: id}
		if rp.Reverse {
			l = link{a: id, b: owner}
		}
		ls = append(ls, l)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has(fill(rp.Owner, params), owner) {
		ownerType, _ := s.engine.mainTypeFor(rp.Owner)
		notFoundFor(w, ownerType)
		return
	}
	if route.Kind == KindLinkRemove {
		s.removeLinks(rp.Rel, scope, ls)
		writeJSON(w, status, schema, nil)
		return
	}
	if rp.Target != "" {
		targetColl := fill(rp.Target, params)
		for _, v := range ids {
			if id, _ := v.(string); !s.has(targetColl, id) {
				targetType, _ := s.engine.mainTypeFor(rp.Target)
				notFoundFor(w, targetType)
				return
			}
		}
	}
	s.addLinks(rp.Rel, scope, ls)
	writeJSON(w, status, schema, nil)
}

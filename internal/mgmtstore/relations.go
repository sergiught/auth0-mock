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
	// ScopeColl is the collection whose objects scope the link set (the
	// ScopeParam id), e.g. "/organizations"; "" means unscoped.
	ScopeColl string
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
var relations = wire([]*relation{relUserRoles, relRolePermissions, relUserPermissions, relOrgMembers, relOrgMemberRoles})

var relUserRoles = &relation{Name: "user-roles", Paths: []relPath{
	{Template: "/users/{id}/roles", Owner: "/users", OwnerParam: "id", Target: "/roles", BodyKey: "roles"},
	{Template: "/roles/{id}/users", Owner: "/roles", OwnerParam: "id", Target: "/users", BodyKey: "users", Reverse: true},
}}

// The permission relations have no Target: their b-end is permKey(rsi, name),
// and the link's fields hold the pair.
var relRolePermissions = &relation{Name: "role-permissions", Paths: []relPath{
	{Template: "/roles/{id}/permissions", Owner: "/roles", OwnerParam: "id", BodyKey: "permissions"},
}}

var relUserPermissions = &relation{Name: "user-permissions", Paths: []relPath{
	{Template: "/users/{id}/permissions", Owner: "/users", OwnerParam: "id", BodyKey: "permissions"},
}}

var relOrgMembers = &relation{Name: "org-members", Paths: []relPath{
	{Template: "/organizations/{id}/members", Owner: "/organizations", OwnerParam: "id", Target: "/users", BodyKey: "members"},
	{Template: "/users/{id}/organizations", Owner: "/users", OwnerParam: "id", Target: "/organizations", BodyKey: "organizations", Reverse: true},
}}

// Member roles are scoped to the organization, so one user can hold different
// roles in different organizations.
var relOrgMemberRoles = &relation{Name: "org-member-roles", ScopeColl: "/organizations", Paths: []relPath{
	{Template: "/organizations/{id}/members/{user_id}/roles", Owner: "/users", OwnerParam: "user_id", Target: "/roles", BodyKey: "roles", ScopeParam: "id"},
	{Template: "/organizations/{id}/roles/{role_id}/members", Owner: "/roles", OwnerParam: "role_id", Target: "/users", BodyKey: "users", Reverse: true, ScopeParam: "id"},
}}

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
	fields Object // Per-link fields, e.g. a permission's resource_server_identifier and permission_name.
}

// permKey is the b-end of a permission link.
func permKey(rsi, name string) string { return rsi + "\n" + name }

// newLink joins owner to other, putting each on the end rp says.
func (rp *relPath) newLink(owner, other string, fields Object) link {
	if rp.Reverse {
		return link{a: other, b: owner, fields: fields}
	}
	return link{a: owner, b: other, fields: fields}
}

// otherEnd is the id of l's end that is not the owner.
func (rp *relPath) otherEnd(l link) string {
	if rp.Reverse {
		return l.a
	}
	return l.b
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
		if rel.ScopeColl == coll {
			delete(s.links, relKey(rel, id))
		}
		for key, ls := range s.links {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			kept := ls[:0]
			for _, l := range ls {
				// An end with no collection (permission pairs) never matches.
				aHit := aColl != "" && aColl == coll && l.a == id
				bHit := bColl != "" && bColl == coll && l.b == id
				if !aHit && !bHit {
					kept = append(kept, l)
				}
			}
			s.links[key] = kept
		}
	}
}

// dropMemberRoles removes the roles the members in removed (links of the
// org-members relation) hold in org. Caller holds s.mu.
func (s *Store) dropMemberRoles(org string, removed []link) {
	key := relKey(relOrgMemberRoles, org)
	kept := s.links[key][:0]
	for _, l := range s.links[key] {
		member := false
		for _, m := range removed {
			member = member || m.b == l.a
		}
		if !member {
			kept = append(kept, l)
		}
	}
	s.links[key] = kept
}

// isMember reports whether userID is a member of organization orgID.
func (s *Store) isMember(orgID, userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return hasLink(s.links[relKey(relOrgMembers, "")], link{a: orgID, b: userID})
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
	if rp.Rel.ScopeColl != "" && !s.hasObject(rp.Rel.ScopeColl, scope) {
		scopeType, _ := s.engine.mainTypeFor(rp.Rel.ScopeColl)
		notFoundFor(w, scopeType)
		return
	}
	otherColl := fill(rp.Target, params)
	page, itemSchema, badFrom := pageList(op, r, listShapeOf(schema), func(win func(n int) (int, int)) (int, []Object) {
		s.mu.Lock()
		defer s.mu.Unlock()
		var found []Object
		if rp.Target == "" {
			found = s.permissionItems(rp, owner)
		} else if c := s.colls[otherColl]; c != nil {
			for _, l := range s.linksOf(rp.Rel, scope, owner, rp.Reverse) {
				if o := c.objs[rp.otherEnd(l)]; o != nil {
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
	var proj *openapi3.SchemaRef
	if rp.Target != "" {
		proj, _, _ = s.engine.schemas(rp.Target)
	}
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
		if rp.Target == "" {
			p, _ := v.(map[string]any)
			rsi, _ := p["resource_server_identifier"].(string)
			name, _ := p["permission_name"].(string)
			ls = append(ls, rp.newLink(owner, permKey(rsi, name), Object{"resource_server_identifier": rsi, "permission_name": name}))
			continue
		}
		id, _ := v.(string)
		ls = append(ls, rp.newLink(owner, id, nil))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has(fill(rp.Owner, params), owner) {
		ownerType, _ := s.engine.mainTypeFor(rp.Owner)
		notFoundFor(w, ownerType)
		return
	}
	if rp.Rel.ScopeColl != "" && !s.has(rp.Rel.ScopeColl, scope) {
		scopeType, _ := s.engine.mainTypeFor(rp.Rel.ScopeColl)
		notFoundFor(w, scopeType)
		return
	}
	if route.Kind == KindLinkRemove {
		s.removeLinks(rp.Rel, scope, ls)
		if rp.Rel == relOrgMembers {
			s.dropMemberRoles(owner, ls)
		}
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

// permission is one resource-server permission a user holds, with where each
// grant comes from.
type permission struct {
	rsi, name string
	sources   []any
}

// userPermissions returns the permissions owner holds directly and through
// roles, in first-seen order (direct first), each with its sources. Caller
// holds s.mu.
func (s *Store) userPermissions(owner string) []permission {
	var out []permission
	at := map[string]int{}
	add := func(l link, src Object) {
		if l.fields == nil {
			return
		}
		if i, ok := at[l.b]; ok {
			out[i].sources = append(out[i].sources, src)
			return
		}
		at[l.b] = len(out)
		rsi, _ := l.fields["resource_server_identifier"].(string)
		name, _ := l.fields["permission_name"].(string)
		out = append(out, permission{rsi: rsi, name: name, sources: []any{src}})
	}
	for _, l := range s.linksOf(relUserPermissions, "", owner, false) {
		add(l, Object{"source_id": "", "source_name": "", "source_type": "DIRECT"})
	}
	for _, rl := range s.linksOf(relUserRoles, "", owner, false) {
		role := s.colls["/roles"].objs[rl.b]
		if role == nil {
			continue
		}
		name, _ := role["name"].(string)
		for _, l := range s.linksOf(relRolePermissions, "", rl.b, false) {
			add(l, Object{"source_id": rl.b, "source_name": name, "source_type": "ROLE"})
		}
	}
	return out
}

// permissionItems builds the response items of a permission relation path.
// Caller holds s.mu.
func (s *Store) permissionItems(rp *relPath, owner string) []Object {
	var perms []permission
	if rp.Rel == relUserPermissions {
		perms = s.userPermissions(owner)
	} else {
		for _, l := range s.linksOf(rp.Rel, "", owner, false) {
			rsi, _ := l.fields["resource_server_identifier"].(string)
			name, _ := l.fields["permission_name"].(string)
			perms = append(perms, permission{rsi: rsi, name: name})
		}
	}
	out := make([]Object, 0, len(perms))
	for _, p := range perms {
		item := Object{"resource_server_identifier": p.rsi, "permission_name": p.name}
		s.describePermission(item, p.rsi, p.name)
		if rp.Rel == relUserPermissions {
			item["sources"] = p.sources
		}
		out = append(out, item)
	}
	return out
}

// describePermission fills resource_server_name and description from the
// stored resource server whose identifier is rsi, leaving them out when there
// is none. Caller holds s.mu.
func (s *Store) describePermission(item Object, rsi, name string) {
	c := s.colls["/resource-servers"]
	if c == nil {
		return
	}
	for _, id := range c.order {
		rs := c.objs[id]
		if rs == nil || rs["identifier"] != rsi {
			continue
		}
		if n, ok := rs["name"].(string); ok {
			item["resource_server_name"] = n
		}
		scopes, _ := rs["scopes"].([]any)
		for _, sc := range scopes {
			m, _ := sc.(map[string]any)
			if m["value"] == name {
				if d, ok := m["description"].(string); ok {
					item["description"] = d
				}
			}
		}
		return
	}
}

// effectivePermissions returns the permission names userID holds directly and
// through roles, deduplicated in first-seen order and, when audience is not
// empty, only those on that resource server. A non-empty orgID adds the
// permissions of the user's roles in that organization.
func (s *Store) effectivePermissions(userID, audience, orgID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	seen := map[string]bool{}
	for _, p := range s.userPermissions(userID) {
		if (audience == "" || p.rsi == audience) && !seen[p.name] {
			seen[p.name] = true
			out = append(out, p.name)
		}
	}
	if orgID != "" {
		for _, ml := range s.linksOf(relOrgMemberRoles, orgID, userID, false) {
			for _, l := range s.linksOf(relRolePermissions, "", ml.b, false) {
				name, _ := l.fields["permission_name"].(string)
				rsi, _ := l.fields["resource_server_identifier"].(string)
				if (audience == "" || rsi == audience) && !seen[name] {
					seen[name] = true
					out = append(out, name)
				}
			}
		}
	}
	return out
}

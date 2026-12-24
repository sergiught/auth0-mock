package mgmtstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
)

// target is what a seed key (a path under /api/v2) maps to.
type target struct {
	route    Route
	params   map[string]string
	settings bool
	// Request validates a seed object, response is what a write returns, and
	// read is what a GET of one item returns (collections only).
	request, response, read *openapi3.SchemaRef
	// Proj stands for every write body of the collection when projecting.
	proj *openapi3.SchemaRef
	// Removable names the keys a supported update can remove (a PATCH setting
	// them to null), so a seed may omit them although create requires them.
	removable map[string]bool
	// UpdateProps lists the schemas update bodies give each top-level key,
	// so a seed may hold what an update accepts.
	updateProps map[string][]*openapi3.SchemaRef
}

func bodySchema(op *openapi3.Operation) *openapi3.SchemaRef {
	if op == nil || op.RequestBody == nil || op.RequestBody.Value == nil {
		return nil
	}
	if media := op.RequestBody.Value.Content.Get("application/json"); media != nil {
		return media.Schema
	}
	return nil
}

// match finds the collection-create or settings route whose template fits
// path, preferring the template with the fewest parameters.
func (e *Engine) match(path string) (Route, map[string]string, bool) {
	var best Route
	var params map[string]string
	found := false
	for _, op := range e.ops {
		r, ok := e.routes[routeKey(op.Method, op.Template)]
		if !ok || (r.Kind != KindCreate && r.Kind != KindSettingsMerge && r.Kind != KindSettingsReplace) {
			continue
		}
		p, ok := pathParams(r.Collection, path)
		if !ok {
			continue
		}
		if !found || strings.Count(r.Collection, "{") < strings.Count(best.Collection, "{") {
			best, params, found = r, p, true
		}
	}
	return best, params, found
}

// lookup maps a path such as "/organizations/org_1/invitations" to the
// collection or settings route that stores it.
func (e *Engine) lookup(path string) (target, bool) {
	best, params, ok := e.match(path)
	if !ok {
		return target{}, false
	}
	t := target{route: best, params: params, settings: best.Kind != KindCreate}
	set := e.schemaCache[best.Collection]
	t.request, t.response, t.read, t.proj, t.removable, t.updateProps = set.request, set.response, set.read, set.proj, set.removable, set.updateProps
	return t, true
}

// checkPathParams validates the decoded path parameters of a seed key against
// the parameter schemas of the operations that serve its route, so a key GET
// and PUT would reject (an unknown prompt language) is rejected up front.
func (e *Engine) checkPathParams(t target) error {
	for _, op := range e.ops {
		if r, ok := e.routes[routeKey(op.Method, op.Template)]; !ok || r.Collection != t.route.Collection {
			continue
		}
		for _, p := range op.Op.Parameters {
			val, has := t.params[p.Value.Name]
			if p.Value.In != "path" || !has || p.Value.Schema == nil || p.Value.Schema.Value == nil {
				continue
			}
			if err := p.Value.Schema.Value.VisitJSON(val, patternOption, openapi3.DisableSchemaErrorDetails()); err != nil {
				return fmt.Errorf("path parameter %q: %q is not valid", p.Value.Name, val)
			}
		}
	}
	return nil
}

// schemas returns the schema that stands for every write body of the
// collection or settings path (what projection treats as request-only keys),
// the response schema of its create or settings read, and the response
// schema of reading one item (collections only).
func (e *Engine) schemas(collection string) (proj, response, read *openapi3.SchemaRef) {
	set := e.schemaCache[collection]
	return set.proj, set.response, set.read
}

// schemaSet is the cached result of scanSchemas for one collection.
type schemaSet struct {
	request, response, read, proj *openapi3.SchemaRef
	removable                     map[string]bool
	updateProps                   map[string][]*openapi3.SchemaRef
}

// cacheSchemas scans the operations once per collection, so schemas never
// rescans them. The cache is immutable once NewEngine returns.
func (e *Engine) cacheSchemas() {
	e.schemaCache = map[string]schemaSet{}
	for _, r := range e.routes {
		if _, done := e.schemaCache[r.Collection]; !done {
			req, resp, read, proj, removable, updateProps := e.scanSchemas(r.Collection)
			e.schemaCache[r.Collection] = schemaSet{req, resp, read, proj, removable, updateProps}
		}
	}
}

// literalAt reports whether the stored key matches a route whose segment at
// index idx (counting the empty segment before the leading slash) is a
// literal, so it is a sibling route rather than a child of an item there.
func (e *Engine) literalAt(key string, idx int) bool {
	r, _, ok := e.match(key)
	if !ok {
		return false
	}
	segs := strings.Split(r.Collection, "/")
	return idx < len(segs) && !isParam(segs[idx])
}

func (e *Engine) scanSchemas(collection string) (request, response, read, proj *openapi3.SchemaRef, removable map[string]bool, updateProps map[string][]*openapi3.SchemaRef) {
	var putBody *openapi3.SchemaRef
	var bodies openapi3.SchemaRefs
	var list *openapi3.SchemaRef
	removable = map[string]bool{}
	updateProps = map[string][]*openapi3.SchemaRef{}
	for _, op := range e.ops {
		r, ok := e.routes[routeKey(op.Method, op.Template)]
		if !ok || r.Collection != collection {
			continue
		}
		_, resp := successResponse(op.Op)
		if writesBody(r.Kind) {
			if b := bodySchema(op.Op); b != nil {
				bodies = append(bodies, b)
				if r.Kind != KindCreate {
					addUpdate(removable, updateProps, b)
				}
			}
		}
		switch r.Kind {
		case KindCreate:
			request, response = bodySchema(op.Op), resp
		case KindList:
			list = resp
		case KindRead:
			read = resp
		case KindSettingsRead:
			response = resp
		case KindSettingsMerge:
			request = bodySchema(op.Op)
		case KindSettingsReplace:
			putBody = bodySchema(op.Op)
		}
	}
	if request == nil {
		request = putBody
	}
	if read == nil {
		read = listItems(list)
	}
	return request, response, read, writeSchema(request, bodies), removable, updateProps
}

// listItems returns the item schema of a list response, plain or inside a
// paged envelope. A collection without an item GET reads back through it, as
// its create response may declare far fewer fields than the list returns.
func listItems(list *openapi3.SchemaRef) *openapi3.SchemaRef {
	shape := listShapeOf(list)
	switch {
	case shape.plain && shape.plainItems != nil:
		return shape.plainItems
	case len(shape.wrappers) > 0:
		return shape.wrappers[0].items
	}
	return nil
}

// writeSchema returns one schema declaring every key any write body does, the
// creating or settings-patch body first so its nested schemas win. A key only
// an update body declares (client_id on a user PATCH) is request-only too.
func writeSchema(first *openapi3.SchemaRef, bodies openapi3.SchemaRefs) *openapi3.SchemaRef {
	all := openapi3.SchemaRefs{}
	if first != nil {
		all = append(all, first)
	}
	for _, b := range bodies {
		if b != first {
			all = append(all, b)
		}
	}
	switch len(all) {
	case 0:
		return nil
	case 1:
		return all[0]
	}
	return &openapi3.SchemaRef{Value: &openapi3.Schema{AllOf: all}}
}

// checkObject validates one seed object against the request schema. Keys the
// request schema lacks but the response schema declares (such as logins_count
// in an export) are checked against that response property and dropped from
// the validated copy, at every nesting level. A key neither schema declares is
// accepted when the response schema allows additionalProperties (checked
// against that schema when it gives one), otherwise it is an error. The
// original object is stored by the caller, untouched.
func (t target) checkObject(obj Object) error {
	obj = withListedProviders(t.route.Collection, obj)
	if err := t.checkRequest(obj); err != nil {
		return err
	}
	// The object is stored as given, so it must also read back valid: check it
	// as GET would project it, as the write path does.
	read := t.read
	if read == nil {
		read = t.response
	}
	return checkPresent(project(obj, read, t.proj), read)
}

// withListedProviders returns obj as it is to be validated: a user gets a copy
// with auth0 for each identity provider that is an external strategy, as the
// user schema lists only some of them. Anything else is left for the schema to
// check.
func withListedProviders(collection string, obj Object) Object {
	ids, ok := obj["identities"].([]any)
	if !ok || collection != "/users" {
		return obj
	}
	listed := slices.Clone(ids)
	for i, v := range listed {
		id, _ := v.(map[string]any)
		provider, _ := id["provider"].(string)
		if _, external := externalStrategies[provider]; external {
			id = maps.Clone(id)
			id["provider"] = "auth0"
			listed[i] = id
		}
	}
	out := maps.Clone(obj)
	out["identities"] = listed
	return out
}

// checkRequest validates obj against the request schema (see checkObject).
func (t target) checkRequest(obj Object) error {
	if t.request == nil || t.request.Value == nil {
		// No request schema to validate against: check the supplied keys
		// against the response schemas instead. Generated and required response
		// fields may be missing, so only the keys present are checked.
		return checkPresent(obj, t.response, t.read)
	}
	filtered := any(obj)
	if len(schemaProps(t.request)) > 0 {
		var err error
		if filtered, err = normalizeSeed(t.request, []*openapi3.SchemaRef{t.response, t.read}, obj, 0); err != nil {
			return err
		}
		filtered = t.acceptUpdateValues(t.fillRemovable(filtered))
	}
	return t.request.Value.VisitJSON(filtered,
		openapi3.VisitAsRequest(), patternOption, openapi3.DisableSchemaErrorDetails())
}

// addUpdate records an update body's top-level properties: each that accepts
// null is removable, and each is a schema a seed value may satisfy.
func addUpdate(removable map[string]bool, updateProps map[string][]*openapi3.SchemaRef, body *openapi3.SchemaRef) {
	addNullable(removable, body)
	for k, p := range schemaProps(body) {
		updateProps[k] = append(updateProps[k], p)
	}
}

// addNullable marks each top-level property of body that accepts null.
func addNullable(out map[string]bool, body *openapi3.SchemaRef) {
	for k, p := range schemaProps(body) {
		if allowsNull(p, 0) {
			out[k] = true
		}
	}
}

// fillRemovable gives a minimal value to each required request field the seed
// omits when an update can remove it, so an exported state after such an
// update still loads. Supplied values are untouched, and so still validated.
func (t target) fillRemovable(v any) any {
	obj, ok := v.(map[string]any)
	if !ok {
		return v
	}
	props := schemaProps(t.request)
	var out map[string]any
	for _, k := range collectRequired(t.request, 0) {
		if _, has := obj[k]; has || !t.removable[k] {
			continue
		}
		if out == nil {
			out = maps.Clone(obj)
		}
		out[k] = MinimalValue(props[k])
	}
	if out == nil {
		return v
	}
	return out
}

// acceptUpdateValues stands in, for each top-level key whose value the create
// body rejects but an update body accepts, a value the create body accepts
// (the key is dropped when create does not require it). The write path stores
// such a value, so the export must reload. A value no body accepts is left in
// place, so the create schema reports it.
func (t target) acceptUpdateValues(v any) any {
	obj, ok := v.(map[string]any)
	if !ok {
		return v
	}
	branch := selectBranch(t.request, obj, 0)
	props := schemaProps(branch)
	required := collectRequired(branch, 0)
	var out map[string]any
	for k, val := range obj {
		create := props[k]
		if create == nil || acceptsRequest(create, val) {
			continue
		}
		if !slices.ContainsFunc(t.updateProps[k], func(u *openapi3.SchemaRef) bool { return acceptsRequest(u, val) }) {
			continue
		}
		if out == nil {
			out = maps.Clone(obj)
		}
		if slices.Contains(required, k) {
			out[k] = MinimalValue(create)
		} else {
			delete(out, k)
		}
	}
	if out == nil {
		return v
	}
	return out
}

func acceptsRequest(prop *openapi3.SchemaRef, v any) bool {
	return prop.Value == nil || prop.Value.VisitJSON(v, openapi3.VisitAsRequest(), patternOption, openapi3.DisableSchemaErrorDetails()) == nil
}

// normalizeSeed returns a copy of v shaped for request validation: response
// only keys are validated against resps and dropped, response-allowed extras
// are dropped, and required request fields GET never returns (a user's
// connection, an action secret's value) get a minimal value. A value with no
// response counterpart passes through unchanged.
func normalizeSeed(req *openapi3.SchemaRef, resps []*openapi3.SchemaRef, v any, depth int) (any, error) {
	if req == nil || req.Value == nil || depth > maxSchemaDepth {
		return v, nil
	}
	req = selectBranch(req, withoutResponseOnly(req, resps, v), 0)
	resps = slices.Clone(resps)
	for i, r := range resps {
		resps[i] = selectBranch(r, v, 0)
	}
	switch val := v.(type) {
	case []any:
		if req.Value.Items == nil {
			return v, nil
		}
		var itemResps []*openapi3.SchemaRef
		for _, r := range resps {
			if r != nil && r.Value != nil {
				itemResps = append(itemResps, r.Value.Items)
			}
		}
		out := make([]any, len(val))
		for i, item := range val {
			n, err := normalizeSeed(req.Value.Items, itemResps, item, depth+1)
			if err != nil {
				return nil, fmt.Errorf("item %d: %w", i, err)
			}
			out[i] = n
		}
		return out, nil
	case map[string]any:
		return normalizeObject(req, resps, val, depth)
	}
	return v, nil
}

// withoutResponseOnly returns v without the keys that only the response
// schemas declare, so picking a request branch is not thrown off by them.
func withoutResponseOnly(req *openapi3.SchemaRef, resps []*openapi3.SchemaRef, v any) any {
	obj, ok := v.(map[string]any)
	if !ok {
		return v
	}
	reqProps := schemaProps(req)
	respProps, _, _ := responseShape(resps)
	out := make(map[string]any, len(obj))
	for k, val := range obj {
		_, inReq := reqProps[k]
		if _, inResp := respProps[k]; inResp && !inReq {
			continue
		}
		out[k] = val
	}
	return out
}

// responseShape merges what the response schemas declare: their properties
// and whether (and how) they allow undeclared keys.
func responseShape(resps []*openapi3.SchemaRef) (props map[string]*openapi3.SchemaRef, extras bool, extraSchema *openapi3.SchemaRef) {
	props = map[string]*openapi3.SchemaRef{}
	for _, r := range resps {
		maps.Copy(props, schemaProps(r))
		if ok, sch := additionalProps(r, 0); ok {
			extras = true
			if extraSchema == nil {
				extraSchema = sch
			}
		}
	}
	return props, extras, extraSchema
}

func normalizeObject(req *openapi3.SchemaRef, resps []*openapi3.SchemaRef, obj Object, depth int) (any, error) {
	reqProps := schemaProps(req)
	respProps, extras, extraSchema := responseShape(resps)
	if len(reqProps) == 0 || (len(respProps) == 0 && !extras) {
		return obj, nil
	}
	filtered := Object{}
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		if rq, ok := reqProps[k]; ok {
			var childResps []*openapi3.SchemaRef
			if rp, ok := respProps[k]; ok {
				childResps = []*openapi3.SchemaRef{rp}
			}
			n, err := normalizeSeed(rq, childResps, obj[k], depth+1)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", k, err)
			}
			filtered[k] = n
			continue
		}
		rp, declared := respProps[k]
		if !declared && !extras {
			return nil, fmt.Errorf("unknown key %q", k)
		}
		if !declared {
			rp = extraSchema
		}
		if err := checkResponseValue(rp, obj[k]); err != nil {
			return nil, fmt.Errorf("key %q: %w", k, err)
		}
	}
	for _, k := range collectRequired(req, 0) {
		if _, has := filtered[k]; has {
			continue
		}
		if _, inResp := respProps[k]; !inResp {
			filtered[k] = MinimalValue(reqProps[k])
		}
	}
	return filtered, nil
}

// checkPresent validates each non-null top-level key of state that a response
// schema declares against that property, with full nested validation. Keys no
// schema declares and absent required keys are not errors. The first schema
// declaring a key wins.
func checkPresent(state Object, resps ...*openapi3.SchemaRef) error {
	var propSets []map[string]*openapi3.SchemaRef
	for _, r := range resps {
		propSets = append(propSets, schemaProps(selectBranch(r, state, 0)))
	}
	for _, k := range slices.Sorted(maps.Keys(state)) {
		for _, props := range propSets {
			if p, ok := props[k]; ok {
				if err := checkResponseValue(p, state[k]); err != nil {
					return fmt.Errorf("key %q: %w", k, err)
				}
				break
			}
		}
	}
	return nil
}

func checkResponseValue(prop *openapi3.SchemaRef, v any) error {
	if prop == nil || prop.Value == nil {
		return nil
	}
	return prop.Value.VisitJSON(v,
		openapi3.VisitAsResponse(), patternOption, openapi3.DisableSchemaErrorDetails())
}

func (t target) parent() (coll, id string, ok bool) {
	if t.route.Parent == "" {
		return "", "", false
	}
	last := lastSegment(t.route.Parent)
	return fill(strings.TrimSuffix(t.route.Parent, "/"+last), t.params), t.params[paramName(last)], true
}

// Load fills the store from seed data: keys are paths under /api/v2 without
// the leading slash, a collection takes an array of objects and a settings
// path takes an object. Objects go through the create path; ids and
// timestamps the seed carries are kept.
//
// Load replaces the store's contents with the seed and is all-or-nothing:
// the seed is built in a scratch store and swapped in only when every key
// loaded, so on error the store is unchanged. Callers wipe first anyway.
func (s *Store) Load(data map[string]json.RawMessage) error {
	scratch := s.engine.NewStore(s.now)
	scratch.max = s.max
	scratch.log = s.log
	if err := scratch.loadAll(data); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.colls, s.settings, s.secrets, s.links = scratch.colls, scratch.settings, scratch.secrets, scratch.links
	// Fresh generations from this store's counter, never reusing one.
	s.gens = map[string]uint64{}
	s.goneClients = map[string]struct{}{}
	s.goneLogins = map[string]map[string]struct{}{}
	if c := s.colls["/users"]; c != nil {
		for _, id := range c.order {
			s.assignGenLocked("/users", id)
		}
	}
	return nil
}

func (s *Store) loadAll(data map[string]json.RawMessage) error {
	keys := slices.Sorted(maps.Keys(data))
	sort.SliceStable(keys, func(i, j int) bool {
		return strings.Count(keys[i], "/") < strings.Count(keys[j], "/")
	})
	for _, key := range keys {
		if key == relationsKey {
			continue
		}
		if err := s.loadKey(key, data[key]); err != nil {
			return err
		}
	}
	if err := s.linkSeededConns(); err != nil {
		return err
	}
	// Relations load last, so both ends of every link are in the seed.
	if rawVal, ok := data[relationsKey]; ok {
		return s.loadRelations(rawVal)
	}
	return nil
}

func (s *Store) loadKey(key string, rawVal json.RawMessage) error {
	if rp, params, ok := s.engine.relPathAt("/" + key); ok {
		return s.loadTopLevelLinks(key, rp, params, rawVal)
	}
	t, ok := s.engine.lookup("/" + key)
	if !ok {
		return fmt.Errorf("management.%q: not a stored collection or settings path", key)
	}
	if err := s.engine.checkPathParams(t); err != nil {
		return fmt.Errorf("management.%q: %w", key, err)
	}
	path := fill(t.route.Collection, t.params) // Escaped, as Serve looks it up.
	if pc, pid, has := t.parent(); has {
		if _, found := s.get(pc, pid); !found {
			return fmt.Errorf("management.%q: parent %q is not in the seed", key, strings.TrimPrefix(pc+"/"+pid, "/"))
		}
	}
	if t.settings {
		var obj Object
		if err := decodeJSON(rawVal, &obj); err != nil || obj == nil {
			return fmt.Errorf("management.%q: must be an object", key)
		}
		// An empty snapshot is what a null patch leaves behind, and a PATCH
		// schema may require a property, so only a non-empty one is checked.
		if len(obj) > 0 {
			if err := t.checkObject(obj); err != nil {
				return fmt.Errorf("management.%s: %w", key, err)
			}
		}
		_, _ = s.replaceSettings(path, obj, parentRef{}) // Parent checked above.
		return nil
	}
	var items []Object
	if err := decodeJSON(rawVal, &items); err != nil || items == nil {
		return fmt.Errorf("management.%q: must be an array of objects", key)
	}
	for i, obj := range items {
		if err := s.loadItem(path, t, obj); err != nil {
			return fmt.Errorf("management.%s[%d]: %w", key, i, err)
		}
	}
	return nil
}

// loadTopLevelLinks loads a relation path seeded at the top level of
// management: only the PR 1 org connections key may be.
func (s *Store) loadTopLevelLinks(key string, rp *relPath, params map[string]string, rawVal json.RawMessage) error {
	if rp != &relOrgConnections.Paths[1] {
		return fmt.Errorf("management.%q: relation links belong under management.relations", key)
	}
	return s.loadLinks(fmt.Sprintf("management.%q", key), rp, params, rawVal)
}

// relationsKey is the management key holding every relation's links.
const relationsKey = "relations"

// relPathAt finds the relation path whose template fits path.
func (e *Engine) relPathAt(path string) (*relPath, map[string]string, bool) {
	for _, rel := range relations {
		for i := range rel.Paths {
			rp := &rel.Paths[i]
			if params, ok := pathParams(rp.Template, path); ok {
				return rp, params, true
			}
		}
	}
	return nil, nil, false
}

// loadRelations loads management.relations: each key is the owning path of a
// relation with ids filled in, each value the links its POST body carries.
func (s *Store) loadRelations(rawVal json.RawMessage) error {
	var all map[string]json.RawMessage
	if err := decodeJSON(rawVal, &all); err != nil || all == nil {
		return fmt.Errorf("management.%s: must be an object", relationsKey)
	}
	type entry struct {
		key    string
		rp     *relPath
		params map[string]string
	}
	var entries []entry
	for _, key := range slices.Sorted(maps.Keys(all)) {
		rp, params, ok := s.engine.relPathAt("/" + key)
		if !ok || rp.Reverse {
			return fmt.Errorf("management.%s.%q: not an owning relation path", relationsKey, key)
		}
		entries = append(entries, entry{key, rp, params})
	}
	// A relation's order in the table puts members before member roles.
	order := func(rp *relPath) int { return slices.Index(relations, rp.Rel) }
	slices.SortStableFunc(entries, func(a, b entry) int { return order(a.rp) - order(b.rp) })
	for _, e := range entries {
		if err := s.loadLinks(fmt.Sprintf("management.%s.%q", relationsKey, e.key), e.rp, e.params, all[e.key]); err != nil {
			return err
		}
	}
	return nil
}

// postBody returns the body one link item travels in on the path's POST, so
// a seed item is checked by the schema the API checks it with.
func (rp *relPath) postBody(item any) Object {
	if rp.IDField != "" && rp.Single {
		obj, _ := item.(map[string]any)
		return obj
	}
	return Object{rp.BodyKey: []any{item}}
}

// checkLinkItem validates one seed item against the path's POST schema.
func (e *Engine) checkLinkItem(rp *relPath, item any) error {
	if rp.IDField != "" {
		return e.checkLinkObject(rp, item)
	}
	for _, op := range e.ops {
		if op.Method != http.MethodPost || strings.TrimPrefix(op.Template, "/api/v2") != rp.Template {
			continue
		}
		body := bodySchema(op.Op)
		if body == nil || body.Value == nil {
			return nil
		}
		return body.Value.VisitJSON(rp.postBody(item), openapi3.VisitAsRequest(), patternOption, openapi3.DisableSchemaErrorDetails())
	}
	return nil
}

// linkFieldSchemas returns, per field name, the schemas of that field in the
// POST and PATCH bodies of every path that writes rel's links: the aliases of
// a relation can each take fields the others lack, and the store holds the
// union.
func (e *Engine) linkFieldSchemas(rel *relation) map[string][]*openapi3.SchemaRef {
	out := map[string][]*openapi3.SchemaRef{}
	for i := range rel.Paths {
		rp := &rel.Paths[i]
		patch := rp.Template + "/{" + rp.ItemParam + "}"
		for _, op := range e.ops {
			tmpl := strings.TrimPrefix(op.Template, "/api/v2")
			isPost := op.Method == http.MethodPost && tmpl == rp.Template
			isPatch := op.Method == http.MethodPatch && rp.ItemParam != "" && tmpl == patch
			if !isPost && !isPatch {
				continue
			}
			body := bodySchema(op.Op)
			if body == nil || body.Value == nil {
				continue
			}
			props := body.Value.Properties
			if isPost && !rp.Single {
				props = itemProps(body.Value.Properties[rp.BodyKey])
			}
			for k, ref := range props {
				out[k] = append(out[k], ref)
			}
		}
	}
	return out
}

// itemProps returns the properties of the objects in an array property.
func itemProps(arr *openapi3.SchemaRef) openapi3.Schemas {
	if arr == nil || arr.Value == nil || arr.Value.Items == nil || arr.Value.Items.Value == nil {
		return nil
	}
	return arr.Value.Items.Value.Properties
}

// checkLinkObject validates one seed link object of an IDField relation field
// by field, against the union of schemas linkFieldSchemas holds. A null is
// accepted (Export writes one for a defaulted field a PATCH removed), as is a
// defaulted field no schema describes.
func (e *Engine) checkLinkObject(rp *relPath, item any) error {
	obj, ok := item.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	if id, _ := obj[rp.IDField].(string); id == "" {
		return fmt.Errorf("property %q is missing", rp.IDField)
	}
	schemas := e.linkFieldSchemas(rp.Rel)
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		v := obj[k]
		refs := schemas[k]
		_, defaulted := rp.Rel.Defaults[k]
		switch {
		case len(refs) == 0 && defaulted, v == nil && k != rp.IDField:
			continue
		case len(refs) == 0:
			return fmt.Errorf("property %q is unsupported", k)
		}
		err := checkAgainst(refs, v)
		if err != nil {
			return fmt.Errorf("property %q: %w", k, err)
		}
	}
	return nil
}

// checkAgainst reports whether v fits one of refs; a schema-less ref accepts.
func checkAgainst(refs []*openapi3.SchemaRef, v any) error {
	var err error
	for _, ref := range refs {
		if ref.Value == nil {
			return nil
		}
		if err = ref.Value.VisitJSON(v, openapi3.VisitAsRequest(), patternOption, openapi3.DisableSchemaErrorDetails()); err == nil {
			return nil
		}
	}
	return err
}

// linkPatch returns the keys of a link PATCH body worth storing: those a
// POST or PATCH schema of the relation's paths describes (or a default
// names), never IDField or SubKey, so Export always reloads. A known key of
// the wrong type is an error. Nulls pass, as a seed accepts them.
func (e *Engine) linkPatch(rp *relPath, patch Object) (Object, error) {
	schemas := e.linkFieldSchemas(rp.Rel)
	out := Object{}
	for _, k := range slices.Sorted(maps.Keys(patch)) {
		v := patch[k]
		_, defaulted := rp.Rel.Defaults[k]
		refs := schemas[k]
		switch {
		case k == rp.IDField || k == rp.SubKey, len(refs) == 0 && !defaulted:
			continue
		case v == nil, len(refs) == 0:
		default:
			if err := checkAgainst(refs, v); err != nil {
				return nil, fmt.Errorf("property %q: %w", k, err)
			}
		}
		out[k] = v
	}
	return out, nil
}

// loadLinks links the owner the path names to each seed item. Both ends must
// already be in the seed; label prefixes every error.
func (s *Store) loadLinks(label string, rp *relPath, params map[string]string, rawVal json.RawMessage) error {
	var items []any
	if err := decodeJSON(rawVal, &items); err != nil || items == nil {
		return fmt.Errorf("%s: must be an array", label)
	}
	owner, scope := params[rp.OwnerParam], params[rp.ScopeParam]
	if !s.has(fill(rp.Owner, params), owner) {
		ownerType, _ := s.engine.mainTypeFor(rp.Owner)
		return fmt.Errorf("%s: %s", label, ownerType.notFoundMsg)
	}
	if rp.Rel.ScopeColl != "" && !s.has(rp.Rel.ScopeColl, scope) {
		scopeType, _ := s.engine.mainTypeFor(rp.Rel.ScopeColl)
		return fmt.Errorf("%s: %s", label, scopeType.notFoundMsg)
	}
	target := fill(rp.Target, params)
	for i, item := range items {
		if err := s.engine.checkLinkItem(rp, item); err != nil {
			return fmt.Errorf("%s[%d]: %w", label, i, err)
		}
		var l link
		switch obj, _ := item.(map[string]any); {
		case rp.Target == "":
			rsi, _ := obj["resource_server_identifier"].(string)
			name, _ := obj["permission_name"].(string)
			l = rp.newLink(owner, permKey(rsi, name), Object{"resource_server_identifier": rsi, "permission_name": name})
		case rp.IDField != "":
			id, _ := obj[rp.IDField].(string)
			fields := rp.newFields(obj)
			// An explicit null removes the field: no default applies.
			maps.DeleteFunc(fields, func(_ string, v any) bool { return v == nil })
			l = rp.newLink(owner, id, fields)
		default:
			id, _ := item.(string)
			l = rp.newLink(owner, id, nil)
		}
		if rp.Target != "" && !s.has(target, rp.otherEnd(l)) {
			targetType, _ := s.engine.mainTypeFor(rp.Target)
			return fmt.Errorf("%s[%d]: %s", label, i, targetType.notFoundMsg)
		}
		s.addLinks(rp.Rel, scope, []link{l})
	}
	return nil
}

// loadItem checks one seed object and adds it through the create path.
func (s *Store) loadItem(path string, t target, obj Object) error {
	if obj == nil {
		return errors.New("must be an object")
	}
	mt, _ := s.engine.mainTypeFor(t.route.Collection)
	var pobj Object
	if pc, pid, has := t.parent(); has {
		pobj, _ = s.get(pc, pid)
	}
	// An explicit null on a defaulted field records a PATCH removal: take
	// it out before checking, and keep the default from refilling it.
	removed := s.takeRemovedDefaults(mt, obj, pobj)
	if err := t.checkObject(obj); err != nil {
		return err
	}
	var conns []any
	if rp := s.engine.orgConnectionsPath(t.route.Collection); rp != nil {
		conns, _ = obj["enabled_connections"].([]any)
		delete(obj, "enabled_connections")
	}
	fillID(obj, t.route.IDField, mt, t.response, createCtx{now: s.now(), parent: pobj, store: s})
	for _, k := range removed {
		delete(obj, k)
	}
	pw, hasPW := mt.takeSecret(obj)
	var secret *string
	if hasPW {
		secret = &pw
	}
	_, err := s.insert(path, t.route.IDField, obj, stampFor(t.response), true, parentRef{}, mt.rules(), secret)
	if err == nil && conns != nil {
		id, _ := obj[t.route.IDField].(string)
		s.seeded = append(s.seeded, seededConns{id, conns})
	}
	switch {
	case errors.Is(err, errConflict):
		return fmt.Errorf("duplicate id %v", obj[t.route.IDField])
	case errors.Is(err, errUnique):
		var ue *uniqueErr
		errors.As(err, &ue)
		return errors.New(ue.rule.msg)
	case errors.Is(err, errLimit):
		return fmt.Errorf("%d objects is the most %s holds", s.max, path)
	}
	return err
}

// CheckSeed reports the error Load would return for data, without touching
// any store.
func (e *Engine) CheckSeed(data map[string]json.RawMessage) error {
	return e.NewStore(time.Now).loadAll(data)
}

// CheckSeed reports the error Load would return for data, without changing
// this store.
func (s *Store) CheckSeed(data map[string]json.RawMessage) error {
	return s.engine.CheckSeed(data)
}

// Export returns the stored data in seed shape: every non-empty collection as
// an array of objects projected like a GET response, and every written
// settings path as stored.
func (s *Store) Export() map[string]any {
	snap := s.snapshot()
	colls := snap.colls
	settings := snap.settings
	rels := snap.rels
	out := map[string]any{}
	// One scan of the snapshot, not a locked copy of the connections per item.
	strategies := connectionStrategies(colls["/connections"])
	for _, k := range slices.Sorted(maps.Keys(colls)) {
		t, ok := s.engine.lookup(k) // Stored keys are already escaped.
		if !ok {
			continue
		}
		schema := t.read
		if schema == nil {
			schema = t.response
		}
		items := projectAll(colls[k], schema, t.proj)
		s.markRemovedDefaults(t, colls[k], items, strategies)
		out[strings.TrimPrefix(k, "/")] = items
	}
	for k, o := range settings {
		if t, ok := s.engine.lookup(k); ok {
			o = project(o, t.response, t.proj)
		}
		out[strings.TrimPrefix(k, "/")] = o
	}
	if len(rels) > 0 {
		out[relationsKey] = rels
	}
	return out
}

// snapshot is a copy of the exportable state taken under one lock hold, so
// the relations in it always match the objects they link.
type snapshot struct {
	colls    map[string][]Object
	settings map[string]Object
	rels     map[string]any
}

// snapshot copies the non-empty collections, the settings and the links
// under one acquisition of s.mu. The caller projects the copy unlocked.
func (s *Store) snapshot() snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := snapshot{
		colls:    make(map[string][]Object, len(s.colls)),
		settings: make(map[string]Object, len(s.settings)),
	}
	for k, c := range s.colls {
		if len(c.order) == 0 {
			continue
		}
		objs := make([]Object, 0, len(c.order))
		for _, id := range c.order {
			objs = append(objs, copyObject(c.objs[id]))
		}
		snap.colls[k] = objs
	}
	for k, o := range s.settings {
		snap.settings[k] = copyObject(o)
	}
	snap.rels = s.exportLinks()
	return snap
}

var linkKeyEscaper = strings.NewReplacer("%", "%25", "/", "%2F")

// exportLinks returns the links in seed shape: each key is the owning path
// of a relation with ids filled in, each value the items its POST carries,
// in link order. Caller holds s.mu.
func (s *Store) exportLinks() map[string]any {
	out := map[string]any{}
	for _, rel := range relations {
		rp := &rel.Paths[0]
		for _, ckey := range slices.Sorted(maps.Keys(s.links)) {
			scope, ok := strings.CutPrefix(ckey, rel.Name+"\x00")
			if !ok {
				continue
			}
			byOwner := map[string][]any{}
			for _, l := range s.links[ckey] {
				owner := l.a
				if rp.Reverse {
					owner = l.b
				}
				byOwner[owner] = append(byOwner[owner], rp.seedItem(l))
			}
			for owner, items := range byOwner {
				params := map[string]string{rp.OwnerParam: linkKeyEscaper.Replace(owner)}
				if rp.ScopeParam != "" {
					params[rp.ScopeParam] = linkKeyEscaper.Replace(scope)
				}
				out[strings.TrimPrefix(fillRaw(rp.Template, params), "/")] = items
			}
		}
	}
	return out
}

// fillRaw replaces every {param} segment of template with its value, as is.
func fillRaw(template string, params map[string]string) string {
	segs := strings.Split(template, "/")
	for i, seg := range segs {
		if isParam(seg) {
			segs[i] = params[paramName(seg)]
		}
	}
	return strings.Join(segs, "/")
}

// seedItem is the item l takes in a seed: the other end's id, a permission
// pair, or the POST object holding the id and the link's fields.
func (rp *relPath) seedItem(l link) any {
	switch {
	case rp.Target == "":
		return copyObject(l.fields)
	case rp.IDField != "":
		obj := copyObject(l.fields)
		// A defaulted field a PATCH removed exports as an explicit null,
		// so a reload does not restore the default.
		for k := range rp.Rel.Defaults {
			if _, ok := obj[k]; !ok {
				obj[k] = nil
			}
		}
		obj[rp.IDField] = rp.otherEnd(l)
		return obj
	}
	return rp.otherEnd(l)
}

// markRemovedDefaults writes an explicit null into each exported item for a
// field its type's create defaults would fill but the stored object lacks (a
// PATCH removed it), so Load does not apply the default again.
func (s *Store) markRemovedDefaults(t target, stored, items []Object, strategies map[string]string) {
	mt, _ := s.engine.mainTypeFor(t.route.Collection)
	if mt == nil || mt.defaults == nil {
		return
	}
	var pobj Object
	if pc, pid, has := t.parent(); has {
		pobj, _ = s.get(pc, pid)
	}
	for i, o := range stored {
		def := copyObject(o)
		mt.defaults(def, createCtx{now: s.now(), parent: pobj, store: s, strategies: strategies})
		for k := range def {
			if _, ok := o[k]; !ok {
				items[i][k] = nil
			}
		}
	}
}

// takeRemovedDefaults deletes from obj each key holding an explicit null that
// mt's create defaults would fill, and returns those keys. A key the defaults
// overwrite whatever it holds, such as a variation's feature_flag_id, is
// derived rather than defaulted: its null is deleted but not returned, so the
// defaults fill it again.
func (s *Store) takeRemovedDefaults(mt *mainType, obj, parent Object) []string {
	if mt == nil || mt.defaults == nil {
		return nil
	}
	var removed []string
	probe := Object{}
	for k, v := range obj {
		if v == nil {
			removed = append(removed, k)
		} else {
			probe[k] = v
		}
	}
	if len(removed) == 0 {
		return nil
	}
	ctx := createCtx{now: s.now(), parent: parent, store: s}
	def := copyObject(probe)
	mt.defaults(def, ctx)
	derived := func(k string) bool {
		const sentinel = "\x00kept"
		p := copyObject(probe)
		p[k] = sentinel
		mt.defaults(p, ctx)
		return p[k] != sentinel
	}
	removed = slices.DeleteFunc(removed, func(k string) bool { _, ok := def[k]; return !ok })
	for _, k := range removed {
		delete(obj, k)
	}
	return slices.DeleteFunc(removed, derived)
}

// linkSeededConns turns the enabled_connections of seed organizations into
// links, as POST /organizations does; a duplicate of a link under relations
// keeps the first, as the relation loader does.
func (s *Store) linkSeededConns() error {
	rp := s.engine.orgConnectionsPath("/organizations")
	for _, sc := range s.seeded {
		// A seed that loaded before links were made here may name a
		// connection it lacks: skip that entry, as it was never linked.
		kept := make([]any, 0, len(sc.items))
		for _, v := range sc.items {
			item, _ := v.(map[string]any)
			id, _ := item[rp.IDField].(string)
			if !s.has(rp.Target, id) {
				s.log.Warn().Str("organization", sc.org).Str("connection", id).
					Msg("seed: skipping enabled_connections entry for a connection that is not in the seed")
				continue
			}
			kept = append(kept, v)
		}
		items, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		label := fmt.Sprintf("management.organizations: organization %q enabled_connections", sc.org)
		if err := s.loadLinks(label, rp, map[string]string{rp.OwnerParam: sc.org}, items); err != nil {
			return err
		}
	}
	s.seeded = nil
	return nil
}

package mgmtstore

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strconv"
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

// matcher reports whether a stored object passes a list's filters.
type matcher func(Object) bool

// filterFn builds a matcher from one filter param's values.
type filterFn func(vals []string) matcher

// listFilters holds, per collection template, the filter params the store
// implements.
var listFilters = map[string]map[string]filterFn{
	"/roles": {
		"name_filter": func(v []string) matcher { return substringMatch("name", v[0]) },
	},
	"/connections": {
		"strategy": func(v []string) matcher { return anyOf("strategy", v) },
		"name":     func(v []string) matcher { return equalMatch("name", v[0]) },
	},
	"/clients": {
		"app_type":       func(v []string) matcher { return anyOf("app_type", v) },
		"is_first_party": boolMatch("is_first_party"),
	},
}

// notFilters names declared params that are paging, field selection, sort or
// search, so they are never reported as ignored filters.
var notFilters = map[string]bool{
	"page": true, "per_page": true, "include_totals": true, "from": true, "take": true,
	"fields": true, "include_fields": true, "sort": true, "q": true, "search_engine": true,
}

func substringMatch(key, sub string) matcher {
	sub = strings.ToLower(sub)
	return func(o Object) bool {
		s, _ := o[key].(string)
		return strings.Contains(strings.ToLower(s), sub)
	}
}

func equalMatch(key, want string) matcher {
	return func(o Object) bool {
		s, _ := o[key].(string)
		return strings.EqualFold(s, want)
	}
}

// anyOf matches when the string at key equals, ignoring case, any of vals;
// each value may itself be a comma-separated list.
func anyOf(key string, vals []string) matcher {
	var want []string
	for _, v := range vals {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				want = append(want, p)
			}
		}
	}
	return func(o Object) bool {
		s, _ := o[key].(string)
		for _, w := range want {
			if strings.EqualFold(s, w) {
				return true
			}
		}
		return false
	}
}

func boolMatch(key string) filterFn {
	return func(v []string) matcher {
		want, err := strconv.ParseBool(v[0])
		if err != nil {
			return nil
		}
		return func(o Object) bool {
			b, ok := o[key].(bool)
			return ok && b == want
		}
	}
}

// simpleFilters returns the matcher for the implemented filter params op
// declares and q carries, and the names of declared filter params it ignores.
// The matcher is nil when nothing filters.
func simpleFilters(route Route, op spec.Operation, q url.Values) (matcher, []string) {
	var ms []matcher
	var ignored []string
	for name, vals := range q {
		if len(vals) == 0 || notFilters[name] || !declares(op, name) {
			continue
		}
		fn := listFilters[route.Collection][name]
		var m matcher
		if fn != nil {
			m = fn(vals)
		}
		if m == nil {
			ignored = append(ignored, name)
			continue
		}
		ms = append(ms, m)
	}
	sort.Strings(ignored)
	if len(ms) == 0 {
		return nil, ignored
	}
	return func(o Object) bool {
		for _, m := range ms {
			if !m(o) {
				return false
			}
		}
		return true
	}, ignored
}

// sortSpec parses `sort=field:1` or `sort=field:-1`; ok is false when the
// request carries no sort.
func sortSpec(q url.Values) (field string, desc bool, ok bool, err error) {
	v := q.Get("sort")
	if v == "" {
		return "", false, false, nil
	}
	field, dir, found := strings.Cut(v, ":")
	if !found || field == "" || (dir != "1" && dir != "-1") {
		return "", false, false, fmt.Errorf("sort: expected field:1 or field:-1")
	}
	return field, dir == "-1", true, nil
}

// sortLess orders objects by field; objects lacking it go last either way.
func sortLess(field string, desc bool) func(a, b Object) bool {
	return func(a, b Object) bool {
		av, aok := a[field]
		bv, bok := b[field]
		if !aok || !bok || av == nil || bv == nil {
			return aok && av != nil && (!bok || bv == nil)
		}
		c := compareValues(av, bv)
		if desc {
			return c > 0
		}
		return c < 0
	}
}

// compareValues is a strict weak order: every value has a fixed type rank,
// and values of one rank compare only with each other. Numbers rank first,
// then date-valued strings, other strings, booleans and everything else.
func compareValues(a, b any) int {
	ra, rb := typeRank(a), typeRank(b)
	if ra != rb {
		return cmpOrdered(ra, rb)
	}
	switch ra {
	case rankNumber:
		x, _ := ratOf(a)
		y, _ := ratOf(b)
		return x.Cmp(y)
	case rankDate:
		tx, _ := parseDate(a.(string))
		ty, _ := parseDate(b.(string))
		return tx.Compare(ty)
	case rankString:
		return strings.Compare(strings.ToLower(a.(string)), strings.ToLower(b.(string)))
	case rankBool:
		return cmpOrdered(btoi(a.(bool)), btoi(b.(bool)))
	}
	return 0
}

// numberOf reports v as a float64 when it is a Go numeric type. Json.Number
// is left to ratOf, which keeps its exact value.
func numberOf(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// ratOf returns the exact value of a number, including a json.Number.
func ratOf(v any) (*big.Rat, bool) {
	if n, ok := v.(json.Number); ok {
		return parseRat(string(n))
	}
	if f, ok := numberOf(v); ok {
		r := new(big.Rat).SetFloat64(f)
		return r, r != nil
	}
	return nil, false
}

// Number limits keep the cost of an exact big.Rat bounded.
const (
	maxNumberLen = 64
	maxExponent  = 400
)

var numberRE = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE]([+-]?[0-9]+))?$`)

// parseNumberLit reads a decimal literal exactly. IsNum is false for text
// that is not a decimal number (fractions, hex, NaN and infinities
// included); tooBig is true for a number longer than maxNumberLen or with an
// exponent beyond maxExponent, which is never built into a Rat.
func parseNumberLit(s string) (r *big.Rat, isNum, tooBig bool) {
	m := numberRE.FindStringSubmatch(s)
	if m == nil {
		return nil, false, false
	}
	if len(s) > maxNumberLen {
		return nil, true, true
	}
	if m[1] != "" {
		if e, err := strconv.Atoi(m[1]); err != nil || e > maxExponent || e < -maxExponent {
			return nil, true, true
		}
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok, false
}

// parseRat parses a number within the limits; anything else, a stored value
// past the limits included, is not numeric.
func parseRat(s string) (*big.Rat, bool) {
	r, isNum, tooBig := parseNumberLit(s)
	return r, isNum && !tooBig
}

const (
	rankNumber = iota
	rankDate
	rankString
	rankBool
	rankOther
)

func typeRank(v any) int {
	if _, ok := ratOf(v); ok {
		return rankNumber
	}
	switch t := v.(type) {
	case string:
		if _, ok := parseDate(t); ok {
			return rankDate
		}
		return rankString
	case bool:
		return rankBool
	}
	return rankOther
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func cmpOrdered[T int | float64](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

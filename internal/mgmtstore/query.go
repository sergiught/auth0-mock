package mgmtstore

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// query is a parsed `q` user-search expression.
type query interface{ match(Object) bool }

// querySyntaxErr reports a q construct the mock does not support; what names
// it and is used verbatim in the 400 message.
type querySyntaxErr struct{ what string }

func (e *querySyntaxErr) Error() string {
	return "query syntax not supported by auth0-mock: " + e.what
}

type (
	andQ []query
	orQ  []query
	notQ struct{ q query }
	// TermQ matches field against value. Prefix means "value*", suffix
	// means "*value"; both set means "*value*".
	termQ struct {
		field, value   string
		prefix, suffix bool
		num            *big.Rat // set for a plain numeric term, matched by value
	}
	rangeQ struct {
		field, lo, hi  string // "*" leaves a bound open.
		loIncl, hiIncl bool
	}
	existsQ struct{ field string }
	// AnyQ is a bare term: it matches any top-level string field.
	anyQ struct{ value string }
)

func (q andQ) match(o Object) bool {
	for _, c := range q {
		if !c.match(o) {
			return false
		}
	}
	return true
}

func (q orQ) match(o Object) bool {
	for _, c := range q {
		if c.match(o) {
			return true
		}
	}
	return false
}

func (q notQ) match(o Object) bool { return !q.q.match(o) }

func (q existsQ) match(o Object) bool {
	for _, v := range lookup(o, q.field) {
		if v != nil {
			return true
		}
	}
	return false
}

func (q anyQ) match(o Object) bool {
	for _, v := range o {
		if s, ok := v.(string); ok && strings.EqualFold(s, q.value) {
			return true
		}
	}
	return false
}

func (q termQ) match(o Object) bool {
	want := strings.ToLower(q.value)
	for _, v := range lookup(o, q.field) {
		if q.num != nil {
			if r, ok := ratOf(v); ok {
				if r.Cmp(q.num) == 0 {
					return true
				}
				continue
			}
		}
		got, ok := scalarString(v)
		if !ok {
			continue
		}
		got = strings.ToLower(got)
		var hit bool
		switch {
		case q.prefix && q.suffix:
			hit = strings.Contains(got, want)
		case q.prefix:
			hit = strings.HasPrefix(got, want)
		case q.suffix:
			hit = strings.HasSuffix(got, want)
		default:
			hit = got == want
		}
		if hit {
			return true
		}
	}
	return false
}

func (q rangeQ) match(o Object) bool {
	for _, v := range lookup(o, q.field) {
		if q.lo != "*" && !boundOK(v, q.lo, q.loIncl, false) {
			continue
		}
		if q.hi != "*" && !boundOK(v, q.hi, q.hiIncl, true) {
			continue
		}
		return true
	}
	return false
}

// boundOK reports whether v satisfies one range bound. A date-only bound
// stands for the whole day: an inclusive upper bound runs to the end of that
// day, an exclusive lower bound starts after it.
func boundOK(v any, bound string, incl, upper bool) bool {
	if s, ok := v.(string); ok && dateOnly(bound) {
		if vt, ok := parseDate(s); ok {
			bt, _ := parseDate(bound)
			if upper == incl { // Inclusive upper or exclusive lower: next midnight.
				bt = bt.AddDate(0, 0, 1)
			}
			if upper {
				return vt.Before(bt)
			}
			return !vt.Before(bt)
		}
	}
	c, ok := cmpBound(v, bound)
	if !ok {
		return false
	}
	if upper {
		return c < 0 || (c == 0 && incl)
	}
	return c > 0 || (c == 0 && incl)
}

func dateOnly(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// lookup walks a dotted path through nested maps; arrays are flattened, so
// the result holds every candidate leaf value.
func lookup(o Object, path string) []any {
	return walk(o, strings.Split(path, "."))
}

func walk(v any, parts []string) []any {
	switch t := v.(type) {
	case []any:
		var out []any
		for _, e := range t {
			out = append(out, walk(e, parts)...)
		}
		return out
	case map[string]any:
		if len(parts) == 0 {
			return []any{t}
		}
		next, ok := t[parts[0]]
		if !ok {
			return nil
		}
		return walk(next, parts[1:])
	}
	if len(parts) == 0 {
		return []any{v}
	}
	return nil
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	}
	if n, ok := v.(json.Number); ok {
		return n.String(), true
	}
	if f, ok := numberOf(v); ok {
		return strconv.FormatFloat(f, 'f', -1, 64), true
	}
	return "", false
}

func parseDate(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// cmpBound compares a stored value with a range bound. A numeric bound
// matches numbers and numeric strings, a date bound matches valid date
// strings, and any other bound matches strings; every other value is a
// non-match.
func cmpBound(v any, bound string) (int, bool) {
	if bn, ok := parseRat(bound); ok {
		vn, ok := ratOf(v)
		if s, isStr := v.(string); isStr {
			vn, ok = parseRat(s)
		}
		if !ok {
			return 0, false
		}
		return vn.Cmp(bn), true
	}
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	if bt, ok := parseDate(bound); ok {
		vt, ok := parseDate(s)
		if !ok {
			return 0, false
		}
		return vt.Compare(bt), true
	}
	return strings.Compare(strings.ToLower(s), strings.ToLower(bound)), true
}

// parseQuery parses a subset of Auth0's user search syntax. Precedence: NOT,
// then AND (explicit or implicit), then OR.
func parseQuery(s string) (query, error) {
	p := &qparser{s: s}
	q, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos < len(p.s) {
		return nil, &querySyntaxErr{"unbalanced bracket"}
	}
	return q, nil
}

type qparser struct {
	s     string
	pos   int
	depth int
}

const maxQueryDepth = 100

// enter counts one level of nesting; call leave when the level ends.
func (p *qparser) enter() error {
	p.depth++
	if p.depth > maxQueryDepth {
		return &querySyntaxErr{"nesting too deep"}
	}
	return nil
}

func (p *qparser) leave() { p.depth-- }

func (p *qparser) skipSpace() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t' || p.s[p.pos] == '\n' || p.s[p.pos] == '\r') {
		p.pos++
	}
}

// peekOp returns the next bare operator word without consuming it.
func (p *qparser) peekOp() string {
	p.skipSpace()
	rest := p.s[p.pos:]
	for _, op := range []string{"AND", "OR", "NOT"} {
		if strings.HasPrefix(rest, op) && (len(rest) == len(op) || strings.ContainsRune(" \t\n\r()", rune(rest[len(op)]))) {
			return op
		}
	}
	return ""
}

// needOperand rejects an operator that is followed by a closing bracket.
func (p *qparser) needOperand() error {
	p.skipSpace()
	if p.pos < len(p.s) && p.s[p.pos] == ')' {
		return &querySyntaxErr{"operator without operand"}
	}
	return nil
}

func (p *qparser) parseOr() (query, error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	parts := orQ{first}
	for p.peekOp() == "OR" {
		p.pos += 2
		if err := p.needOperand(); err != nil {
			return nil, err
		}
		next, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		parts = append(parts, next)
	}
	if len(parts) == 1 {
		return first, nil
	}
	return parts, nil
}

func (p *qparser) parseAnd() (query, error) {
	first, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	parts := andQ{first}
	for {
		op := p.peekOp()
		if op == "OR" || p.pos >= len(p.s) || p.s[p.pos] == ')' {
			break
		}
		if op == "AND" {
			p.pos += 3
			if err := p.needOperand(); err != nil {
				return nil, err
			}
		}
		next, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		parts = append(parts, next)
	}
	if len(parts) == 1 {
		return first, nil
	}
	return parts, nil
}

func (p *qparser) parseNot() (query, error) {
	switch p.peekOp() {
	case "NOT":
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		p.pos += 3
		if err := p.needOperand(); err != nil {
			return nil, err
		}
		q, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notQ{q}, nil
	case "AND", "OR":
		return nil, &querySyntaxErr{"operator without operand"}
	}
	if p.pos < len(p.s) && p.s[p.pos] == '-' {
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		p.pos++
		q, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notQ{q}, nil
	}
	return p.parsePrimary()
}

func (p *qparser) parsePrimary() (query, error) {
	p.skipSpace()
	if p.pos >= len(p.s) {
		return nil, &querySyntaxErr{"empty expression"}
	}
	switch p.s[p.pos] {
	case '(':
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		p.pos++
		q, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.pos >= len(p.s) || p.s[p.pos] != ')' {
			return nil, &querySyntaxErr{"unbalanced bracket"}
		}
		p.pos++
		return q, nil
	case ')':
		return nil, &querySyntaxErr{"unbalanced bracket"}
	}
	word, err := p.scanWord()
	if err != nil {
		return nil, err
	}
	return parseClause(word)
}

// scanWord reads up to the next unquoted, unbracketed space or ')'.
func (p *qparser) scanWord() (string, error) {
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch c {
		case ' ', '\t', '\n', '\r', ')':
			return p.s[start:p.pos], nil
		case '"':
			end := strings.IndexByte(p.s[p.pos+1:], '"')
			if end < 0 {
				return "", &querySyntaxErr{"unbalanced quote"}
			}
			p.pos += end + 2
		case '[', '{':
			closer := "]}"
			end := strings.IndexAny(p.s[p.pos+1:], closer)
			if end < 0 {
				return "", &querySyntaxErr{"unbalanced bracket"}
			}
			p.pos += end + 2
		default:
			p.pos++
		}
	}
	return p.s[start:], nil
}

// checkWord rejects operators that start a clause.
func checkWord(word string) error {
	switch {
	case word == "&&" || word == "||" || word[0] == '!':
		return &querySyntaxErr{"symbolic operator (&&, ||, !)"}
	case word[0] == '+':
		return &querySyntaxErr{"required operator (+)"}
	}
	return nil
}

func parseClause(word string) (query, error) {
	if err := checkWord(word); err != nil {
		return nil, err
	}
	field, val, found := strings.Cut(word, ":")
	if !found || word[0] == '"' {
		if err := checkValue(word); err != nil {
			return nil, err
		}
		if strings.ContainsRune(word, '*') {
			return nil, &querySyntaxErr{"wildcard in a bare term"}
		}
		return anyQ{unquote(word)}, nil
	}
	if field == "" {
		return nil, &querySyntaxErr{"empty field name"}
	}
	if err := checkField(field); err != nil {
		return nil, err
	}
	if val == "" {
		return nil, &querySyntaxErr{"empty value"}
	}
	if val[0] == '(' {
		return nil, &querySyntaxErr{"field grouping"}
	}
	if field == "_exists_" {
		if err := checkField(val); err != nil {
			return nil, err
		}
		return existsQ{val}, nil
	}
	if val[0] == '[' || val[0] == '{' {
		return parseRange(field, val)
	}
	if val[0] == '"' {
		return parsePhrase(field, val)
	}
	return parseTerm(field, val)
}

func parsePhrase(field, val string) (query, error) {
	end := strings.IndexByte(val[1:], '"')
	if end < 0 {
		return nil, &querySyntaxErr{"unbalanced quote"}
	}
	if err := phraseTail(val[end+2:]); err != nil {
		return nil, err
	}
	return termQ{field: field, value: val[1 : end+1]}, nil
}

func parseTerm(field, val string) (query, error) {
	if err := checkValue(val); err != nil {
		return nil, err
	}
	t := termQ{field: field, value: val}
	if strings.HasPrefix(t.value, "*") {
		t.suffix = true
		t.value = t.value[1:]
	}
	if strings.HasSuffix(t.value, "*") {
		t.prefix = true
		t.value = strings.TrimSuffix(t.value, "*")
	}
	if strings.ContainsRune(t.value, '*') {
		return nil, &querySyntaxErr{"wildcard inside a term"}
	}
	if !t.prefix && !t.suffix {
		t.num, _ = parseRat(t.value)
	}
	return t, nil
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// checkValue rejects Lucene constructs the mock does not implement.
func checkValue(v string) error {
	if len(v) >= 2 && v[0] == '"' {
		end := strings.IndexByte(v[1:], '"')
		if end < 0 {
			return nil
		}
		return phraseTail(v[end+2:])
	}
	switch {
	case strings.ContainsRune(v, '\\'):
		return &querySyntaxErr{"escape character (\\)"}
	case len(v) >= 2 && v[0] == '/' && v[len(v)-1] == '/':
		return &querySyntaxErr{"regular expression"}
	case strings.ContainsRune(v, '~'):
		return &querySyntaxErr{"fuzzy match (~)"}
	case strings.ContainsRune(v, '^'):
		return &querySyntaxErr{"boost (^)"}
	case strings.ContainsRune(v, '?'):
		return &querySyntaxErr{"single-character wildcard (?)"}
	case strings.Contains(v, "&&") || strings.Contains(v, "||"):
		return &querySyntaxErr{"symbolic operator (&&, ||, !)"}
	case strings.ContainsAny(v, "()[]{}"):
		return &querySyntaxErr{"unbalanced bracket"}
	}
	return nil
}

// checkField applies the value checks to a field name and rejects wildcards.
func checkField(f string) error {
	if strings.ContainsRune(f, '*') {
		return &querySyntaxErr{"wildcard in a field name"}
	}
	return checkValue(f)
}

// phraseTail rejects a fuzzy or boost modifier after a closing quote.
func phraseTail(tail string) error {
	switch {
	case strings.ContainsRune(tail, '~'):
		return &querySyntaxErr{"fuzzy match (~)"}
	case strings.ContainsRune(tail, '^'):
		return &querySyntaxErr{"boost (^)"}
	case tail != "":
		return &querySyntaxErr{"unbalanced quote"}
	}
	return nil
}

func parseRange(field, val string) (query, error) {
	last := val[len(val)-1]
	if last != ']' && last != '}' {
		return nil, &querySyntaxErr{"unbalanced bracket"}
	}
	parts := strings.Fields(val[1 : len(val)-1])
	if len(parts) != 3 || parts[1] != "TO" {
		return nil, &querySyntaxErr{"malformed range"}
	}
	bounds := [2]string{parts[0], parts[2]}
	for i, b := range bounds {
		if b == "*" {
			continue
		}
		if b[0] == '"' {
			if len(b) < 2 || b[len(b)-1] != '"' {
				return nil, &querySyntaxErr{"unbalanced quote"}
			}
			bounds[i] = b[1 : len(b)-1]
		}
		if err := checkValue(bounds[i]); err != nil {
			return nil, err
		}
	}
	return rangeQ{
		field: field, lo: bounds[0], hi: bounds[1],
		loIncl: val[0] == '[', hiIncl: last == ']',
	}, nil
}

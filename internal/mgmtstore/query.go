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
		num            *big.Rat // Set for a plain numeric term, matched by value.
	}
	rangeQ struct {
		field  string
		lo, hi bound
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
		if q.lo.ok(v, false) && q.hi.ok(v, true) {
			return true
		}
	}
	return false
}

// bound is one pre-parsed range bound: matching only compares.
type bound struct {
	open bool // The `*` bound, which accepts everything.
	incl bool
	kind int // BoundNum, boundDate or boundStr.
	num  *big.Rat
	t    time.Time
	next time.Time // For a date-only bound, midnight of the following day.
	day  bool      // The bound is a date without a time: it stands for the whole day.
	str  string    // Lower-cased.
}

const (
	boundNum = iota
	boundDate
	boundStr
)

// newBound parses a bound once. A numeric bound is exact within the number
// limits; a date-only bound stands for the whole day.
func newBound(s string, incl bool) (bound, error) {
	b := bound{incl: incl}
	r, isNum, tooBig := parseNumberLit(s)
	switch {
	case tooBig:
		return b, &querySyntaxErr{"number out of range"}
	case isNum:
		b.kind, b.num = boundNum, r
	default:
		if t, ok := parseDate(s); ok {
			b.kind, b.t = boundDate, t
			if _, err := time.Parse("2006-01-02", s); err == nil {
				b.day, b.next = true, t.AddDate(0, 0, 1)
			}
		} else {
			b.kind, b.str = boundStr, strings.ToLower(s)
		}
	}
	return b, nil
}

// ok reports whether v satisfies the bound, as the lower bound or, with
// upper, as the upper bound. A numeric bound matches numbers and numeric
// strings, a date bound valid date strings and a string bound strings;
// anything else is a non-match.
func (b bound) ok(v any, upper bool) bool {
	if b.open {
		return true
	}
	c, decided, ok := b.compare(v, upper)
	if decided {
		return ok
	}
	if upper {
		return c < 0 || (c == 0 && b.incl)
	}
	return c > 0 || (c == 0 && b.incl)
}

// compare orders v against the bound. Decided is true when the answer is
// already final (ok), as for a type mismatch or a whole-day date bound.
func (b bound) compare(v any, upper bool) (c int, decided, ok bool) {
	switch b.kind {
	case boundNum:
		vn, isNum := ratOf(v)
		if s, isStr := v.(string); isStr {
			vn, isNum = parseRat(s)
		}
		if !isNum {
			return 0, true, false
		}
		return vn.Cmp(b.num), false, false
	case boundDate:
		s, isStr := v.(string)
		vt, isDate := parseDate(s)
		if !isStr || !isDate {
			return 0, true, false
		}
		if b.day {
			bt := b.t
			if upper == b.incl { // Inclusive upper or exclusive lower: next midnight.
				bt = b.next
			}
			if upper {
				return 0, true, vt.Before(bt)
			}
			return 0, true, !vt.Before(bt)
		}
		return vt.Compare(b.t), false, false
	}
	s, isStr := v.(string)
	if !isStr {
		return 0, true, false
	}
	return strings.Compare(strings.ToLower(s), b.str), false, false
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
			end, _, err := scanRange(p.s[p.pos:])
			if err != nil {
				return "", err
			}
			p.pos += end + 1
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
		return parseBare(word)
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
		return parseExists(val)
	}
	if val[0] == '[' || val[0] == '{' {
		return parseRange(field, val)
	}
	if val[0] == '"' {
		return parsePhrase(field, val)
	}
	return parseTerm(field, val)
}

// parseBare parses a clause without a field: a bare term or phrase.
func parseBare(word string) (query, error) {
	if err := checkValue(word); err != nil {
		return nil, err
	}
	if word[0] != '"' && strings.ContainsRune(word, '*') {
		return nil, &querySyntaxErr{"wildcard in a bare term"}
	}
	return anyQ{unquote(word)}, nil
}

// parseExists parses the operand of _exists_. A quoted operand is a literal
// field name with its quotes removed, so it behaves like the unquoted form.
func parseExists(val string) (query, error) {
	if val[0] != '"' {
		if err := checkField(val); err != nil {
			return nil, err
		}
		return existsQ{val}, nil
	}
	if err := checkValue(val); err != nil {
		return nil, err
	}
	name := unquote(val)
	if name == "" {
		return nil, &querySyntaxErr{"empty value"}
	}
	return existsQ{name}, nil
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
		r, isNum, tooBig := parseNumberLit(t.value)
		if tooBig {
			return nil, &querySyntaxErr{"number out of range"}
		}
		if isNum {
			t.num = r
		}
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
	case strings.ContainsRune(v, '"'):
		return &querySyntaxErr{"unbalanced quote"}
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
	end, parts, err := scanRange(val)
	if err != nil {
		return nil, err
	}
	if end != len(val)-1 {
		return nil, &querySyntaxErr{"unbalanced bracket"}
	}
	last := val[end]
	if len(parts) != 3 || parts[1] != "TO" {
		return nil, &querySyntaxErr{"malformed range"}
	}
	var bs [2]bound
	for i, p := range [2]string{parts[0], parts[2]} {
		if p == "*" {
			bs[i] = bound{open: true}
			continue
		}
		if err := checkValue(p); err != nil {
			return nil, err
		}
		if p[0] == '"' {
			if len(p) < 2 || p[len(p)-1] != '"' {
				return nil, &querySyntaxErr{"unbalanced quote"}
			}
			p = p[1 : len(p)-1]
		} else if strings.ContainsRune(p, '*') {
			return nil, &querySyntaxErr{"wildcard inside a term"}
		}
		incl := val[0] == '['
		if i == 1 {
			incl = last == ']'
		}
		b, err := newBound(p, incl)
		if err != nil {
			return nil, err
		}
		bs[i] = b
	}
	return rangeQ{field: field, lo: bs[0], hi: bs[1]}, nil
}

// scanRange reads a range from its opening bracket in one quote-aware pass.
// It returns the index of the unquoted closing bracket and the tokens in
// between; a quoted token keeps its quotes, and everything inside quotes is
// literal. A quote has no escape: a second quote always closes it, as in
// quoted terms.
func scanRange(s string) (end int, toks []string, err error) {
	start := -1
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case ']', '}':
			if start >= 0 {
				toks = append(toks, s[start:i])
			}
			return i, toks, nil
		case ' ', '\t', '\n', '\r':
			if start >= 0 {
				toks = append(toks, s[start:i])
				start = -1
			}
			continue
		case '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return 0, nil, &querySyntaxErr{"unbalanced quote"}
			}
			if start < 0 {
				start = i
			}
			i += j + 1
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return 0, nil, &querySyntaxErr{"unbalanced bracket"}
}

package mgmtstore

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

var queryUsers = []Object{
	{"id": "1", "email": "Alice@Example.com", "name": "Alice Smith", "logins_count": float64(3), "created_at": "2026-02-01T10:00:00.000Z", "app_metadata": map[string]any{"plan": "pro"}, "blocked": false},
	{"id": "2", "email": "bob@acme.com", "name": "Bob", "logins_count": float64(10), "created_at": "2026-07-01T00:00:00.000Z", "app_metadata": map[string]any{"plan": "free"}, "blocked": true},
	{"id": "3", "email": "amy@acme.com", "name": "Jo Brown", "logins_count": float64(7), "created_at": "2025-12-31T23:00:00.000Z", "blocked": false},
	{"id": "4", "email": "carl@x.org", "name": "a AND (b)", "logins_count": float64(1), "created_at": "2026-06-01T00:00:00.000Z", "app_metadata": map[string]any{"plan": []any{"free", "pro"}}},
	{"id": "5", "email": "joe@x.org", "name": "Joan", "logins_count": float64(20), "created_at": "2026-03-01T00:00:00.000Z", "blocked": true},
	{"id": "6", "email": "zed@x.org", "name": "alice", "logins_count": float64(5), "created_at": "2026-01-01T00:00:00.000Z"},
	{"id": "7", "email": "colon@x.org", "name": "Alice: Smith", "logins_count": float64(2), "created_at": "2026-04-01T00:00:00.000Z", "blocked": true},
}

func TestParseAndMatch(t *testing.T) {
	rows := []struct {
		q    string
		want []string
	}{
		{`email:alice@example.com`, []string{"1"}},
		{`email:ALICE@EXAMPLE.COM`, []string{"1"}},
		{`name:"Alice Smith"`, []string{"1"}},
		{`name:"a AND (b)"`, []string{"4"}},
		{`app_metadata.plan:pro`, []string{"1", "4"}},
		{`name:jo*`, []string{"3", "5"}},
		{`email:*@acme.com`, []string{"2", "3"}},
		{`name:*oan*`, []string{"5"}},
		{`logins_count:[1 TO 10]`, []string{"1", "2", "3", "4", "6", "7"}},
		{`logins_count:{1 TO 10}`, []string{"1", "3", "6", "7"}},
		{`created_at:[2026-01-01 TO *]`, []string{"1", "2", "4", "5", "6", "7"}},
		{`created_at:{* TO 2026-06-01}`, []string{"1", "3", "5", "6", "7"}},
		{`created_at:[* TO 2025-12-31]`, []string{"3"}},
		{`created_at:[* TO 2026-02-01]`, []string{"1", "3", "6"}},
		{`created_at:{2025-12-31 TO *}`, []string{"1", "2", "4", "5", "6", "7"}},
		{`created_at:[2026-06-01 TO *]`, []string{"2", "4"}},
		{`created_at:[* TO 2026-06-01}`, []string{"1", "3", "5", "6", "7"}},
		{`email:a+b@x.com`, nil},
		{`email:z* OR name:jo* AND blocked:true`, []string{"5", "6"}},
		{`_exists_:app_metadata.plan`, []string{"1", "2", "4"}},
		{`NOT blocked:true`, []string{"1", "3", "4", "6"}},
		{`-blocked:true`, []string{"1", "3", "4", "6"}},
		{`email:a* OR name:bob`, []string{"1", "2", "3"}},
		{`email:a* AND logins_count:[5 TO *]`, []string{"3"}},
		{`(email:a* OR email:b*) AND NOT blocked:true`, []string{"1", "3"}},
		{`email:a* name:jo*`, []string{"3"}},
		{`alice`, []string{"6"}},
		{`"Alice Smith"`, []string{"1"}},
		{`"Alice: Smith"`, []string{"7"}},
		{`name:"a&&b"`, nil},
		{`name:"ann bob"`, nil},
		{`"ann"`, nil},
		{`(name:"ann" OR name:"bob")`, []string{"2"}},
		{`email:a|b`, nil},
		{`app_metadata.plan:pro`, []string{"1", "4"}},
	}
	for _, r := range rows {
		t.Run(r.q, func(t *testing.T) {
			q, err := parseQuery(r.q)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			var got []string
			for _, u := range queryUsers {
				if q.match(u) {
					got = append(got, u["id"].(string))
				}
			}
			if !reflect.DeepEqual(got, r.want) {
				t.Fatalf("got %v, want %v", got, r.want)
			}
		})
	}
}

func TestParseUnsupported(t *testing.T) {
	rows := []struct{ q, what string }{
		{`name:jo~`, "fuzzy match (~)"},
		{`name:jo^2`, "boost (^)"},
		{`name:/jo.*/`, "regular expression"},
		{`name:j?n`, "single-character wildcard (?)"},
		{`(name:jo`, "unbalanced bracket"},
		{`name:jo)`, "unbalanced bracket"},
		{`name:"jo`, "unbalanced quote"},
		{`name:[1 TO 2`, "unbalanced bracket"},
		{`name:ann]`, "unbalanced bracket"},
		{`name:ann}`, "unbalanced bracket"},
		{`name:ann(`, "unbalanced bracket"},
		{`]`, "unbalanced bracket"},
		{`logins_count:[1 TO 2~]`, "fuzzy match (~)"},
		{`logins_count:[1~ TO 2]`, "fuzzy match (~)"},
		{`logins_count:[1 TO 2?]`, "single-character wildcard (?)"},
		{`logins_count:[1 TO 2^3]`, "boost (^)"},
		{`_exists_:email~`, "fuzzy match (~)"},
		{`_exists_:email?`, "single-character wildcard (?)"},
		{`"Alice Smith"~2`, "fuzzy match (~)"},
		{`name:"Alice Smith"~2`, "fuzzy match (~)"},
		{`"x"^2`, "boost (^)"},
		{`name:"x"^2`, "boost (^)"},
		{`(name:ann OR)`, "operator without operand"},
		{`(name:ann AND)`, "operator without operand"},
		{`(NOT)`, "operator without operand"},
		{`na\me:ann`, "escape character (\\)"},
		{`na?me:ann`, "single-character wildcard (?)"},
		{`na(me:ann`, "unbalanced bracket"},
		{`na*me:ann`, "wildcard in a field name"},
		{`name:ann||name:bob`, "symbolic operator (&&, ||, !)"},
		{`name:ann&&blocked:true`, "symbolic operator (&&, ||, !)"},
		{`_exists_:email*`, "wildcard in a field name"},
		{`logins_count:["5 TO *]`, "unbalanced quote"},
		{`logins_count:[5 TO "]`, "unbalanced quote"},
		{`logins_count:[1e-100000 TO *]`, "number out of range"},
		{`logins_count:1e-100000`, "number out of range"},
		{`logins_count:1e401`, "number out of range"},
		{`logins_count:[0 TO 1e-401]`, "number out of range"},
		{`logins_count:` + strings.Repeat("1", 65), "number out of range"},
		{`logins_count:[a TO b TO c]`, "malformed range"},
		{`logins_count:["a" "b" TO c]`, "malformed range"},
		{`label:[a*b TO z]`, "wildcard inside a term"},
		{`label:[a* TO z]`, "wildcard inside a term"},
		{`label:[a TO z?]`, "single-character wildcard (?)"},
		{`name:ann"bob"`, "unbalanced quote"},
		{`name:ann"bob"smith`, "unbalanced quote"},
		{`na"me":x`, "unbalanced quote"},
		{`"ann"bob`, "unbalanced quote"},
		{`name:"ann"bob`, "unbalanced quote"},
		{`label:[a"b TO z]`, "unbalanced quote"},
		{`label:[a"b" TO z]`, "unbalanced quote"},
		{`:x`, "empty field name"},
		{`name:("example name" OR "test user")`, "field grouping"},
		{`name:(jo OR test*)`, "field grouping"},
		{`email:a* && name:x`, "symbolic operator (&&, ||, !)"},
		{`email:a* || name:x`, "symbolic operator (&&, ||, !)"},
		{`!blocked:true`, "symbolic operator (&&, ||, !)"},
		{`+email:jo*`, "required operator (+)"},
		{`jo*hn`, "wildcard in a bare term"},
		{`name:jo*hn`, "wildcard inside a term"},
		{`email:jo\@x.co`, "escape character (\\)"},
		{`a AND`, "empty expression"},
		{`AND a`, "operator without operand"},
		{strings.Repeat("(", 101) + "a" + strings.Repeat(")", 101), "nesting too deep"},
		{strings.Repeat("NOT ", 101) + "a", "nesting too deep"},
		{strings.Repeat("-", 101) + "a", "nesting too deep"},
	}
	for _, r := range rows {
		t.Run(r.q, func(t *testing.T) {
			_, err := parseQuery(r.q)
			var se *querySyntaxErr
			if !errors.As(err, &se) || se.what != r.what {
				t.Fatalf("got %v, want what=%q", err, r.what)
			}
		})
	}
}

func TestParseNestingLimit(t *testing.T) {
	for _, s := range []string{
		strings.Repeat("(", 100) + "a" + strings.Repeat(")", 100),
		strings.Repeat("NOT ", 100) + "a",
		strings.Repeat("-", 100) + "a",
	} {
		if _, err := parseQuery(s); err != nil {
			t.Fatalf("100 levels: %v", err)
		}
	}
}

func TestParseHostileInputsDoNotPanic(t *testing.T) {
	for _, s := range []string{"", "((", "))", "name:", "AND", "NOT", "OR", "-", "name:[", "name:[a TO", "name:{1 TO 2]", "a OR", "NOT NOT", `"`, "name:*", "_exists_:", "(a"} {
		t.Run(s, func(t *testing.T) {
			q, err := parseQuery(s)
			if err == nil {
				q.match(queryUsers[0])
				return
			}
			var se *querySyntaxErr
			if !errors.As(err, &se) {
				t.Fatalf("error %v is not a *querySyntaxErr", err)
			}
		})
	}
}

func TestRangeIgnoresIncompatibleTypes(t *testing.T) {
	rows := []struct {
		q    string
		v    any
		want bool
	}{
		{`app_metadata.score:[5 TO *]`, "unknown", false},
		{`app_metadata.score:[5 TO *]`, true, false},
		{`app_metadata.score:[5 TO *]`, 7.0, true},
		{`app_metadata.score:[5 TO *]`, "7", true},
		{`app_metadata.score:[5 TO *]`, "2026-01-01", false},
		{`app_metadata.score:[2026-01-01 TO *]`, 7.0, false},
		{`app_metadata.score:[2026-01-01 TO *]`, "zzz", false},
		{`app_metadata.score:[2026-01-01 TO *]`, "2026-03-01T00:00:00Z", true},
		{`app_metadata.score:[b TO d]`, "c", true},
		{`app_metadata.score:[b TO d]`, 7.0, false},
		{`app_metadata.score:[b TO d]`, true, false},
	}
	for _, r := range rows {
		q, err := parseQuery(r.q)
		if err != nil {
			t.Fatal(err)
		}
		o := Object{"app_metadata": map[string]any{"score": r.v}}
		if got := q.match(o); got != r.want {
			t.Errorf("%s on %#v: got %v, want %v", r.q, r.v, got, r.want)
		}
	}
}

func TestNumericTermsMatchByValue(t *testing.T) {
	match := func(q string, v any) bool {
		p, err := parseQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		return p.match(Object{"n": v})
	}
	for _, v := range []any{json.Number("10"), json.Number("10.0"), json.Number("1e1"), 10.0} {
		if !match("n:10", v) {
			t.Errorf("n:10 should match %#v", v)
		}
	}
	if match("n:10", json.Number("11")) || match("n:10", "10.0") {
		t.Error("n:10 matched a different value or a differently spelled string")
	}
	if !match("n:10", "10") || !match("n:1*", json.Number("10")) {
		t.Error("text matching broke")
	}
	if match("n:9007199254740993", json.Number("9007199254740992")) {
		t.Error("precision lost")
	}
}

func TestQuotedRangeBounds(t *testing.T) {
	q, err := parseQuery(`created_at:["2026-01-01" TO "2026-12-31"]`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range queryUsers {
		if q.match(o) {
			got = append(got, o["id"].(string))
		}
	}
	want := []string{"1", "2", "4", "5", "6", "7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestNumericBoundsAreExactWithinLimits(t *testing.T) {
	match := func(q string, v any) bool {
		p, err := parseQuery(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return p.match(Object{"n": v})
	}
	if !match("n:[0 TO 1e309]", 1.0) || !match("n:[0 TO 1e400]", json.Number("5")) {
		t.Error("bounds beyond float64 but inside the limits must be exact")
	}
	if match("n:[0 TO *]", json.Number("1e100000")) || match("n:[0 TO *]", json.Number(strings.Repeat("9", 70))) {
		t.Error("stored number past the limits must not match a numeric bound")
	}
	if match("n:[0 TO 1e309]", "unknown") {
		t.Error("string matched numeric bound")
	}
}

func TestQuotedRangeBoundsWithSpaces(t *testing.T) {
	q, err := parseQuery(`label:["A B" TO "C D"]`)
	if err != nil {
		t.Fatal(err)
	}
	if !q.match(Object{"label": "B C"}) || q.match(Object{"label": "A"}) || q.match(Object{"label": "D"}) {
		t.Error("quoted string range wrong")
	}
}

func TestRangeBoundWildcards(t *testing.T) {
	rows := []struct {
		q, v string
		want bool
	}{
		{`label:["A?" TO "Z"]`, "B", true},
		{`label:["A?" TO "Z"]`, "A", false},
		{`label:["A?" TO "Z"]`, "A?", true},
		{`label:[* TO m]`, "a", true},
		{`label:[* TO m]`, "z", false},
		{`label:["*" TO "z"]`, "*", true},
		{`label:["*" TO "z"]`, "a", true},
		{`label:["*" TO "z"]`, "!", false},
	}
	for _, r := range rows {
		q, err := parseQuery(r.q)
		if err != nil {
			t.Fatalf("%s: %v", r.q, err)
		}
		if got := q.match(Object{"label": r.v}); got != r.want {
			t.Errorf("%s on %q: got %v want %v", r.q, r.v, got, r.want)
		}
	}
}

func TestQuotedRangeBoundsAreLiteral(t *testing.T) {
	rows := []struct {
		q, v string
		want bool
	}{
		{`label:["A] B" TO "Z"]`, "B", true},
		{`label:["A] B" TO "Z"]`, "A", false},
		{`label:{"a}" TO "z"}`, "b", true},
		{`label:{"a}" TO "z"}`, "a}", false},
		{`label:["a TO b" TO "z"]`, "b", true},
		{`label:["a TO b" TO "z"]`, "a", false},
		{`label:["(x" TO "z"]`, "y", true},
		{`label:["a:b" TO "z"]`, "c", true},
		{`label:["a&&b" TO "z||"]`, "c", true},
		{`label:["a[b" TO "z{"]`, "c", true},
		{`label:["a" TO "z"] AND label:c`, "c", true},
		{`(label:["a" TO "z"])`, "c", true},
		{`"a*b"`, "a*b", true},
		{`"a?b"`, "a?b", true},
	}
	for _, r := range rows {
		q, err := parseQuery(r.q)
		if err != nil {
			t.Errorf("%s: %v", r.q, err)
			continue
		}
		if got := q.match(Object{"label": r.v}); got != r.want {
			t.Errorf("%s on %q: got %v want %v", r.q, r.v, got, r.want)
		}
	}
	for q, what := range map[string]string{
		`label:["a TO z]`:       "unbalanced quote",
		`label:["a\"b" TO "z"]`: "unbalanced quote", // Quoted terms have no escapes either.
		`label:["a" TO "z]`:     "unbalanced quote",
		`label:["a" TO "z"`:     "unbalanced bracket",
		`label:["a" TO "z"]x`:   "unbalanced bracket",
		`label:[a TO b TO c]`:   "malformed range",
	} {
		_, err := parseQuery(q)
		var se *querySyntaxErr
		if !errors.As(err, &se) || se.what != what {
			t.Errorf("%s: got %v want %q", q, err, what)
		}
	}
}

func TestExistsOperandQuoting(t *testing.T) {
	has := Object{"email": "a@x.com", "app_metadata": map[string]any{"plan": "pro"}, "odd*key": 1.0, "a b": 2.0}
	rows := []struct {
		q    string
		want bool
	}{
		{`_exists_:email`, true},
		{`_exists_:"email"`, true},
		{`_exists_:app_metadata.plan`, true},
		{`_exists_:"app_metadata.plan"`, true},
		{`_exists_:"a b"`, true},
		{`_exists_:"odd*key"`, true},
		{`_exists_:"missing"`, false},
		{`NOT _exists_:"email"`, false},
	}
	for _, r := range rows {
		q, err := parseQuery(r.q)
		if err != nil {
			t.Errorf("%s: %v", r.q, err)
			continue
		}
		if got := q.match(has); got != r.want {
			t.Errorf("%s: got %v want %v", r.q, got, r.want)
		}
	}
	for q, what := range map[string]string{
		`_exists_:""`:       "empty value",
		`_exists_:"email"x`: "unbalanced quote",
		`_exists_:"em~"`:    "",
		`_exists_:em*`:      "wildcard in a field name",
		`_exists_:"a"~2`:    "fuzzy match (~)",
		`_exists_:em"ail"`:  "unbalanced quote",
		`"_exists_":email`:  "unbalanced quote",
		`"na"me:x`:          "unbalanced quote",
	} {
		_, err := parseQuery(q)
		var se *querySyntaxErr
		if what == "" {
			if err != nil {
				t.Errorf("%s: %v", q, err)
			}
			continue
		}
		if !errors.As(err, &se) || se.what != what {
			t.Errorf("%s: got %v want %q", q, err, what)
		}
	}
}

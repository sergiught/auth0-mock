package scenario

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/kinbiko/jsonassert"
	"github.com/tidwall/gjson"
)

// jsonAssertPrinter satisfies jsonassert.Printer by buffering Errorf calls so
// the godog step can convert them into a returned error rather than failing
// the surrounding *testing.T directly.
type jsonAssertPrinter struct{ msgs []string }

func (p *jsonAssertPrinter) Errorf(format string, args ...any) {
	p.msgs = append(p.msgs, fmt.Sprintf(format, args...))
}

// RegisterSteps wires the .feature step phrases to Go functions.
func RegisterSteps(sc *godog.ScenarioContext, c *Context) {
	sc.Step(`^the mock is running$`, func() error { return nil })

	sc.Step(`^the mock is running with ISSUER_URL "([^"]+)"$`, func(issuer string) error {
		c.RestartWithIssuer(issuer)
		return nil
	})

	sc.Step(`^the mock is running with TOKEN_ENDPOINT_STRICT$`, func() error {
		c.RestartStrict()
		return nil
	})

	sc.Step(`^the mock is running with LOGIN_PAGE$`, func() error {
		c.RestartLoginPage()
		return nil
	})

	sc.Step(`^the mock is running with SESSION_TTL "([^"]+)" and REFRESH_TOKEN_TTL "([^"]+)"$`, func(sessionTTL, refreshTokenTTL string) error {
		s, err := time.ParseDuration(sessionTTL)
		if err != nil {
			return err
		}
		r, err := time.ParseDuration(refreshTokenTTL)
		if err != nil {
			return err
		}
		c.RestartLoginTTLs(s, r)
		return nil
	})

	sc.Step(`^the mock is running with seed file:$`, func(body *godog.DocString) error {
		return c.RestartWithSeed(body.Content)
	})

	sc.Step(`^the mock restarts with the Management store on$`, func() error {
		return c.RestartMgmtStore("")
	})

	sc.Step(`^the mock restarts with the Management store on and seed file:$`, func(body *godog.DocString) error {
		return c.RestartMgmtStore(body.Content)
	})

	sc.Step(`^the mock restarts with the Management store and LOGIN_PAGE on and seed file:$`, func(body *godog.DocString) error {
		return c.RestartMgmtStoreLoginPage(body.Content)
	})

	// Like the plain bearer steps, with each {{name}} in the path and body
	// replaced by a saved value.
	sc.Step(`^I send "([^"]+)" using saved values with a valid bearer$`, func(target string) error {
		target, err := c.expandSaved(target)
		if err != nil {
			return err
		}
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.Do(method, path, "", true)
		return nil
	})

	sc.Step(`^I send "([^"]+)" using saved values with body and a valid bearer:$`, func(target string, body *godog.DocString) error {
		target, err := c.expandSaved(target)
		if err != nil {
			return err
		}
		content, err := c.expandSaved(body.Content)
		if err != nil {
			return err
		}
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.Do(method, path, content, true)
		return nil
	})

	sc.Step(`^I replace the seed file with:$`, func(body *godog.DocString) error {
		return c.ReplaceSeedFile(body.Content)
	})

	sc.Step(`^I save the response body$`, func() error {
		c.SavedBody = append([]byte(nil), c.LastBody...)
		return nil
	})

	sc.Step(`^the response body equals the saved body$`, func() error {
		if !bytes.Equal(c.LastBody, c.SavedBody) {
			return fmt.Errorf("body differs from the saved body:\n%s\n--- saved ---\n%s", c.LastBody, c.SavedBody)
		}
		return nil
	})

	sc.Step(`^I replace the seed file with the saved body$`, func() error {
		return c.ReplaceSeedFile(string(c.SavedBody))
	})

	sc.Step(`^I delete the seed file$`, func() error {
		return c.DeleteSeedFile()
	})

	// The expected text may itself contain quotes written as \", so the
	// capture is greedy and unescapes them.
	sc.Step(`^starting the mock with seed file fails with "(.+)":$`, func(want string, body *godog.DocString) error {
		want = strings.ReplaceAll(want, `\"`, `"`)
		err := c.RestartWithSeed(body.Content)
		if err == nil {
			return fmt.Errorf("mock started, want failure containing %q", want)
		}
		if !strings.Contains(err.Error(), want) {
			return fmt.Errorf("start error %w does not contain %q", err, want)
		}
		return nil
	})

	sc.Step(`^requests are sent with Host "([^"]+)"$`, func(host string) error {
		c.Host = host
		return nil
	})

	sc.Step(`^I have a valid bearer token minted via Host "([^"]+)"$`, func(host string) error {
		c.MintVia(host)
		return nil
	})

	sc.Step(`^I have a client_credentials bearer token with scope "([^"]*)"$`, func(scope string) error {
		c.MintBearerWithScope(scope)
		if c.BearerTok == "" {
			return fmt.Errorf("failed to mint bearer")
		}
		return nil
	})

	sc.Step(`^I have a valid bearer token$`, func() error {
		c.MintBearer()
		if c.BearerTok == "" {
			return fmt.Errorf("failed to mint bearer")
		}
		return nil
	})

	// Registration expected to succeed (4xx fails the step).
	sc.Step(`^I register an expectation for "([^"]+)" with response:$`, func(target string, body *godog.DocString) error {
		payload, err := expectationBody(target, body.Content)
		if err != nil {
			return err
		}
		c.Do("POST", "/admin0/expectations", payload, false)
		if c.LastResp.StatusCode >= 400 {
			return fmt.Errorf("registration failed: %d %s", c.LastResp.StatusCode, string(c.LastBody))
		}
		return nil
	})

	// Registration expected to fail (assert the 4xx afterwards).
	sc.Step(`^I attempt to register an expectation for "([^"]+)" with response:$`, func(target string, body *godog.DocString) error {
		payload, err := expectationBody(target, body.Content)
		if err != nil {
			return err
		}
		c.Do("POST", "/admin0/expectations", payload, false)
		return nil
	})

	// Full nested-payload registration expected to succeed.
	sc.Step(`^I register the expectation "([^"]+)":$`, func(target string, body *godog.DocString) error {
		payload, err := nestedExpectationBody(target, body.Content)
		if err != nil {
			return err
		}
		c.Do("POST", "/admin0/expectations", payload, false)
		if c.LastResp.StatusCode >= 400 {
			return fmt.Errorf("registration failed: %d %s", c.LastResp.StatusCode, string(c.LastBody))
		}
		return nil
	})

	// Full nested-payload registration expected to fail (assert 4xx after).
	sc.Step(`^I attempt to register the expectation "([^"]+)":$`, func(target string, body *godog.DocString) error {
		payload, err := nestedExpectationBody(target, body.Content)
		if err != nil {
			return err
		}
		c.Do("POST", "/admin0/expectations", payload, false)
		return nil
	})

	sc.Step(`^I clear the expectation for "([^"]+)"$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		payload := fmt.Sprintf(`{"method":%q,"path":%q}`, method, path)
		c.Do("DELETE", "/admin0/expectations", payload, false)
		if c.LastResp.StatusCode != 204 {
			return fmt.Errorf("clear failed: %d %s", c.LastResp.StatusCode, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^I clear all expectations$`, func() error {
		c.Do("DELETE", "/admin0/expectations", "", false)
		if c.LastResp.StatusCode != 204 {
			return fmt.Errorf("clear all failed: %d %s", c.LastResp.StatusCode, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^I reset all mock state$`, func() error {
		c.Do("POST", "/admin0/reset", "", false)
		if c.LastResp.StatusCode != 204 {
			return fmt.Errorf("/admin0/reset failed: %d %s", c.LastResp.StatusCode, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^I list registered expectations$`, func() error {
		c.Do("GET", "/admin0/expectations", "", false)
		return nil
	})

	sc.Step(`^the expectations list has (\d+) entries$`, func(want int) error {
		got := int(gjson.GetBytes(c.LastBody, "expectations.#").Int())
		if got != want {
			return fmt.Errorf("got %d entries, want %d (body=%s)", got, want, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^the expectations list contains "([^"]+)"$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		found := false
		gjson.GetBytes(c.LastBody, "expectations").ForEach(func(_, v gjson.Result) bool {
			if v.Get("method").String() == method && v.Get("path").String() == path {
				found = true
				return false
			}
			return true
		})
		if !found {
			return fmt.Errorf("expectations list does not contain %s %s (body=%s)", method, path, string(c.LastBody))
		}
		return nil
	})

	// The request goes on a connection of its own, so Go does not send it
	// again by itself and the drop reaches the caller.
	sc.Step(`^I send "([^"]+)" and the connection is dropped$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(method, c.BaseURL+path, nil)
		if err != nil {
			return err
		}
		resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err == nil {
			_ = resp.Body.Close()
			return fmt.Errorf("got a %d answer, want a dropped connection", resp.StatusCode)
		}
		if !errors.Is(err, io.EOF) {
			return fmt.Errorf("want the connection closed without an answer, got: %w", err)
		}
		return nil
	})

	sc.Step(`^I send "([^"]+)" with a valid bearer$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.Do(method, path, "", true)
		return nil
	})

	sc.Step(`^I send "([^"]+)" without a bearer$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.Do(method, path, "", false)
		return nil
	})

	sc.Step(`^I send "([^"]+)" with the id_token from the response as id_token_hint$`, func(target string) error {
		tok := gjson.GetBytes(c.LastBody, "id_token").String()
		if tok == "" {
			return fmt.Errorf("no id_token in response")
		}
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		method, path, err := splitTarget(target + sep + "id_token_hint=" + url.QueryEscape(tok))
		if err != nil {
			return err
		}
		c.Do(method, path, "", false)
		return nil
	})

	sc.Step(`^I send "([^"]+)" with body and a valid bearer:$`, func(target string, body *godog.DocString) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.Do(method, path, body.Content, true)
		return nil
	})

	// JSON-body POST (existing).
	sc.Step(`^I post to "([^"]+)" with body:$`, func(path string, body *godog.DocString) error {
		c.Do("POST", path, body.Content, false)
		return nil
	})

	// Form-encoded POST. The DocString is a sequence of "key=value" lines.
	sc.Step(`^I post to "([^"]+)" with form body:$`, func(path string, body *godog.DocString) error {
		c.DoForm("POST", path, parseFormDocString(body.Content), false)
		return nil
	})

	// Same as the form step, with each {{name}} replaced by a saved value.
	sc.Step(`^I post to "([^"]+)" with form body using saved values:$`, func(path string, body *godog.DocString) error {
		path, err := c.expandSaved(path)
		if err != nil {
			return err
		}
		content, err := c.expandSaved(body.Content)
		if err != nil {
			return err
		}
		c.DoForm("POST", path, parseFormDocString(content), false)
		return nil
	})

	sc.Step(`^the response body has a form field named "([^"]+)"$`, func(name string) error {
		if !bytes.Contains(c.LastBody, []byte(`name="`+name+`"`)) {
			return fmt.Errorf("no form field %q in body:\n%s", name, c.LastBody)
		}
		return nil
	})

	// Save the value of a named input from the last HTML page, for the hidden
	// state of a page step.
	sc.Step(`^I save the form field "([^"]+)" from the page as "([^"]+)"$`, func(field, name string) error {
		m := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `" value="([^"]*)"`).FindSubmatch(c.LastBody)
		if m == nil {
			return fmt.Errorf("no form field %q with a value in body:\n%s", field, c.LastBody)
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = html.UnescapeString(string(m[1]))
		return nil
	})

	// Save the ticket of the reset link on the last HTML page.
	sc.Step(`^I save the reset ticket from the page as "([^"]+)"$`, func(name string) error {
		m := regexp.MustCompile(`href="\.\./reset-verify\?ticket=([^"]+)"`).FindSubmatch(c.LastBody)
		if m == nil {
			return fmt.Errorf("no reset link in body:\n%s", c.LastBody)
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = html.UnescapeString(string(m[1]))
		return nil
	})

	// Save the ticket of the reset link in the last JSON response.
	sc.Step(`^I save the reset ticket from the response as "([^"]+)"$`, func(name string) error {
		u, err := url.Parse(gjson.GetBytes(c.LastBody, "ticket").String())
		if err != nil || !strings.HasSuffix(u.Path, "/u/reset-verify") || u.Query().Get("ticket") == "" {
			return fmt.Errorf("no reset link in body:\n%s", c.LastBody)
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = u.Query().Get("ticket")
		return nil
	})

	// GET a path in which each {{name}} is replaced by a saved value.
	sc.Step(`^I get "([^"]+)" using saved values$`, func(path string) error {
		path, err := c.expandSaved(path)
		if err != nil {
			return err
		}
		c.Do("GET", path, "", false)
		return nil
	})

	sc.Step(`^I save the code from the redirect as "([^"]+)"$`, func(name string) error {
		code, err := codeFromLastLocation(c)
		if err != nil {
			return err
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = code
		return nil
	})

	sc.Step(`^I save the login state from the redirect as "([^"]+)"$`, func(name string) error {
		loc := c.LastResp.Header.Get("Location")
		u, err := url.Parse(loc)
		if err != nil {
			return fmt.Errorf("parse Location: %w", err)
		}
		state := u.Query().Get("state")
		if state == "" {
			return fmt.Errorf("location %q has no state param", loc)
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = state
		return nil
	})

	// Same as above, plus an `Authorization: Basic` header built from "id:secret".
	sc.Step(`^I post to "([^"]+)" with form body and Basic credentials "([^"]*)":$`, func(path, creds string, body *godog.DocString) error {
		c.DoFormWithAuthorization("POST", path, parseFormDocString(body.Content),
			"Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
		return nil
	})

	sc.Step(`^I receive a (\d+) response$`, func(want int) error {
		if c.LastResp.StatusCode != want {
			return fmt.Errorf("got %d, want %d (body=%s)", c.LastResp.StatusCode, want, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^the response body contains "([^"]+)"$`, func(needle string) error {
		if !strings.Contains(string(c.LastBody), needle) {
			return fmt.Errorf("body %s does not contain %q", string(c.LastBody), needle)
		}
		return nil
	})

	sc.Step(`^the response body does not contain "([^"]+)"$`, func(needle string) error {
		if strings.Contains(string(c.LastBody), needle) {
			return fmt.Errorf("body %s contains %q", string(c.LastBody), needle)
		}
		return nil
	})

	sc.Step(`^the response JSON path "([^"]+)" matches the regexp "([^"]+)"$`, func(path, pattern string) error {
		got := gjson.GetBytes(c.LastBody, path).String()
		if !regexp.MustCompile(pattern).MatchString(got) {
			return fmt.Errorf("JSON path %s: %q does not match %s (body=%s)", path, got, pattern, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^the response JSON path "([^"]+)" equals "([^"]*)"$`, func(path, want string) error {
		got := gjson.GetBytes(c.LastBody, path).String()
		if got != want {
			return fmt.Errorf("JSON path %s: got %q, want %q (body=%s)", path, got, want, string(c.LastBody))
		}
		return nil
	})

	// Traffic entries are added when a handler returns, so a client can read
	// the log before an earlier request has been recorded. Poll instead.
	sc.Step(`^the traffic log eventually has JSON path "((?:[^"\\]|\\.)+)" equal to "([^"]*)"$`, func(path, want string) error {
		path = strings.ReplaceAll(path, `\"`, `"`)
		deadline := time.Now().Add(2 * time.Second)
		for {
			c.Do("GET", "/admin0/traffic", "", false)
			if got := gjson.GetBytes(c.LastBody, path).String(); got == want {
				return nil
			} else if time.Now().After(deadline) {
				return fmt.Errorf("traffic JSON path %s: got %q, want %q (body=%s)", path, got, want, string(c.LastBody))
			}
			time.Sleep(25 * time.Millisecond)
		}
	})

	sc.Step(`^I save the response JSON path "([^"]+)" as "([^"]+)"$`, func(path, name string) error {
		got := gjson.GetBytes(c.LastBody, path)
		if !got.Exists() {
			return fmt.Errorf("JSON path %s does not exist (body=%s)", path, string(c.LastBody))
		}
		if c.SavedValues == nil {
			c.SavedValues = map[string]string{}
		}
		c.SavedValues[name] = got.String()
		return nil
	})

	sc.Step(`^the response JSON path "([^"]+)" does not equal the saved "([^"]+)"$`, func(path, name string) error {
		want, ok := c.SavedValues[name]
		if !ok {
			return fmt.Errorf("no saved value %q", name)
		}
		got := gjson.GetBytes(c.LastBody, path)
		if !got.Exists() || got.String() == want {
			return fmt.Errorf("JSON path %s: got %q (exists=%v), must exist and differ from saved %q", path, got.String(), got.Exists(), name)
		}
		return nil
	})

	sc.Step(`^the response JSON path "([^"]+)" exists$`, func(path string) error {
		if !gjson.GetBytes(c.LastBody, path).Exists() {
			return fmt.Errorf("JSON path %s does not exist (body=%s)", path, string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^the response JSON path "([^"]+)" does not exist$`, func(path string) error {
		if gjson.GetBytes(c.LastBody, path).Exists() {
			return fmt.Errorf("JSON path %s exists (body=%s)", path, string(c.LastBody))
		}
		return nil
	})

	// Match the entire response body against a JSON shape. Use "<<PRESENCE>>"
	// for fields whose values are truly runtime-random (signed JWTs, UUIDs).
	// Use "${BASE_URL}" inside string values to refer to the live server's
	// base URL (e.g. "http://127.0.0.1:RANDOM_PORT") so URL-shaped fields can
	// be asserted concretely instead of with PRESENCE.
	// See https://github.com/kinbiko/jsonassert for the full DSL.
	sc.Step(`^the response body should match the JSON pattern:$`, func(pattern *godog.DocString) error {
		expanded := strings.ReplaceAll(pattern.Content, "${BASE_URL}", c.BaseURL)
		p := &jsonAssertPrinter{}
		jsonassert.New(p).Assertf(string(c.LastBody), "%s", expanded)
		if len(p.msgs) > 0 {
			return fmt.Errorf("JSON pattern mismatch:\n%s\n\nactual body:\n%s",
				strings.Join(p.msgs, "\n"), string(c.LastBody))
		}
		return nil
	})

	sc.Step(`^I keep cookies$`, func() error {
		c.KeepCookies()
		return nil
	})

	sc.Step(`^the response header "([^"]+)" contains "([^"]+)"$`, func(name, needle string) error {
		for _, got := range c.LastResp.Header.Values(name) {
			if strings.Contains(got, needle) {
				return nil
			}
		}
		return fmt.Errorf("header %s: %q does not contain %q", name, c.LastResp.Header.Values(name), needle)
	})

	sc.Step(`^the response header "([^"]+)" equals "([^"]+)"$`, func(name, want string) error {
		got := c.LastResp.Header.Get(name)
		if got != want {
			return fmt.Errorf("header %s: got %q, want %q", name, got, want)
		}
		return nil
	})

	sc.Step(`^the response header "([^"]+)" does not exist$`, func(name string) error {
		if vals := c.LastResp.Header.Values(name); len(vals) > 0 {
			return fmt.Errorf("header %s: got %q, want it absent", name, vals)
		}
		return nil
	})

	sc.Step(`^I send "([^"]+)" with headers:$`, func(target string, table *godog.Table) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(method, c.BaseURL+path, nil)
		if err != nil {
			return err
		}
		for _, row := range table.Rows {
			if len(row.Cells) != 2 {
				return fmt.Errorf("header rows need a name and a value, got %d cells", len(row.Cells))
			}
			req.Header.Set(row.Cells[0].Value, row.Cells[1].Value)
		}
		resp, err := c.client().Do(req)
		if err != nil {
			return err
		}
		c.LastResp = resp
		c.LastBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return nil
	})

	sc.Step(`^the response Location header contains "([^"]+)"$`, func(needle string) error {
		loc := c.LastResp.Header.Get("Location")
		if !strings.Contains(loc, needle) {
			return fmt.Errorf("location %q does not contain %q", loc, needle)
		}
		return nil
	})

	sc.Step(`^the redirect fragment id_token claim "([^"]+)" equals "([^"]+)"$`, func(claim, want string) error {
		got, err := fragmentIDTokenClaim(c, claim)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("id_token claim %q = %q, want %q", claim, got, want)
		}
		return nil
	})

	sc.Step(`^the access_token verifies against the published JWKS$`, func() error {
		tok := gjson.GetBytes(c.LastBody, "access_token").String()
		if tok == "" {
			return fmt.Errorf("no access_token in last response (body=%s)", string(c.LastBody))
		}
		return c.VerifyAccessTokenAgainstJWKS(tok)
	})

	sc.Step(`^I save the access_token as my bearer$`, func() error {
		tok := gjson.GetBytes(c.LastBody, "access_token").String()
		if tok == "" {
			return fmt.Errorf("no access_token in last response")
		}
		c.BearerTok = tok
		return nil
	})

	// RFC 6750 2.2: my bearer sent as an access_token form field, no header.
	sc.Step(`^I post "([^"]+)" with my bearer as the access_token form field$`, func(path string) error {
		c.DoForm("POST", path, url.Values{"access_token": {c.BearerTok}}, false)
		return nil
	})

	sc.Step(`^I post "([^"]+)" with my bearer in both the header and the access_token form field$`, func(path string) error {
		c.DoForm("POST", path, url.Values{"access_token": {c.BearerTok}}, true)
		return nil
	})

	// JSON-body request with an explicit verb (covers PUT/DELETE for admin0).
	sc.Step(`^I (PUT|POST|DELETE|PATCH) "([^"]+)" with body:$`, func(method, path string, body *godog.DocString) error {
		c.Do(method, path, body.Content, false)
		return nil
	})

	// Bodyless request with an explicit verb (covers GET/DELETE on
	// admin endpoints that don't require a body).
	sc.Step(`^I (GET|PUT|DELETE) "([^"]+)"$`, func(method, path string) error {
		c.Do(method, path, "", false)
		return nil
	})

	// Decode the access_token from the last response and assert on its claims.
	sc.Step(`^the access_token claim "([^"]+)" equals "([^"]*)"$`, func(claim, want string) error {
		got, err := claimValueFromAccessToken(c.LastBody, claim)
		if err != nil {
			return err
		}
		if got.String() != want {
			return fmt.Errorf("claim %q: got %q, want %q", claim, got.String(), want)
		}
		return nil
	})

	sc.Step(`^the access_token claim "([^"]+)" ends with "([^"]*)"$`, func(claim, suffix string) error {
		got, err := claimValueFromAccessToken(c.LastBody, claim)
		if err != nil {
			return err
		}
		if !strings.HasSuffix(got.String(), suffix) {
			return fmt.Errorf("claim %q: got %q, want suffix %q", claim, got.String(), suffix)
		}
		return nil
	})

	// True absence check — `equals ""` can't tell absent from empty/null
	// (gjson's Result.String() returns "" for all three).
	sc.Step(`^the access_token claim "([^"]+)" is absent$`, func(claim string) error {
		got, err := claimValueFromAccessToken(c.LastBody, claim)
		if err != nil {
			return err
		}
		if got.Exists() {
			return fmt.Errorf("claim %q: expected absent, found %q", claim, got.String())
		}
		return nil
	})

	// PKCE: capture the `code` from the last /authorize redirect and POST it
	// through /oauth/token with the supplied verifier. The challenge is the
	// S256 hash of the verifier.
	sc.Step(`^I start /authorize with code_verifier "([^"]+)"$`, func(verifier string) error {
		challenge := pkceS256Challenge(verifier)
		q := url.Values{}
		q.Set("client_id", "demo")
		q.Set("redirect_uri", "https://app/cb")
		q.Set("state", "s1")
		q.Set("response_type", "code")
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
		c.Do("GET", "/authorize?"+q.Encode(), "", false)
		return nil
	})

	sc.Step(`^I start /authorize with nonce "([^"]+)"$`, func(nonce string) error {
		q := url.Values{}
		q.Set("client_id", "demo")
		q.Set("redirect_uri", "https://app/cb")
		q.Set("response_type", "code")
		q.Set("nonce", nonce)
		c.Do("GET", "/authorize?"+q.Encode(), "", false)
		return nil
	})

	sc.Step(`^I start /authorize with login_hint "([^"]+)"$`, func(hint string) error {
		q := url.Values{}
		q.Set("client_id", "demo")
		q.Set("redirect_uri", "https://app/cb")
		q.Set("response_type", "code")
		q.Set("login_hint", hint)
		c.Do("GET", "/authorize?"+q.Encode(), "", false)
		return nil
	})

	sc.Step(`^the id_token claim "([^"]+)" equals "([^"]*)"$`, func(claim, want string) error {
		got, err := claimValueFromToken(c.LastBody, "id_token", claim)
		if err != nil {
			return err
		}
		if got.String() != want {
			return fmt.Errorf("id_token claim %q: got %q, want %q", claim, got.String(), want)
		}
		return nil
	})

	sc.Step(`^the id_token claim "([^"]+)" array contains "([^"]+)"$`, func(claim, item string) error {
		got, err := claimValueFromToken(c.LastBody, "id_token", claim)
		if err != nil {
			return err
		}
		if !got.IsArray() {
			return fmt.Errorf("id_token claim %q is not an array (got %s)", claim, got.Raw)
		}
		for _, v := range got.Array() {
			if v.String() == item {
				return nil
			}
		}
		return fmt.Errorf("id_token claim %q array does not contain %q (got %s)", claim, item, got.Raw)
	})

	sc.Step(`^I exchange the code with verifier "([^"]+)"$`, func(verifier string) error {
		code, err := codeFromLastLocation(c)
		if err != nil {
			return err
		}
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("client_id", "demo")
		form.Set("code", code)
		form.Set("redirect_uri", "https://app/cb")
		form.Set("code_verifier", verifier)
		c.DoForm("POST", "/oauth/token", form, false)
		return nil
	})

	// MFA: capture the mfa_token from a 403 mfa_required response so a follow-up
	// step can present it on /oauth/token with one of the mfa-* grants.
	sc.Step(`^I save the mfa_token from the response$`, func() error {
		tok := gjson.GetBytes(c.LastBody, "mfa_token").String()
		if tok == "" {
			return fmt.Errorf("no mfa_token in response (body=%s)", string(c.LastBody))
		}
		c.MFAToken = tok
		return nil
	})

	// MFA: call an endpoint with the saved mfa_token as the bearer.
	sc.Step(`^I send "([^"]+)" with the saved mfa_token as bearer$`, func(target string) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.DoWithAuthorization(method, path, "", "Bearer "+c.MFAToken)
		return nil
	})

	sc.Step(`^I send "([^"]+)" with the saved mfa_token as bearer and body:$`, func(target string, body *godog.DocString) error {
		method, path, err := splitTarget(target)
		if err != nil {
			return err
		}
		c.DoWithAuthorization(method, path, body.Content, "Bearer "+c.MFAToken)
		return nil
	})

	sc.Step(`^I save the refresh_token from the response$`, func() error {
		tok := gjson.GetBytes(c.LastBody, "refresh_token").String()
		if tok == "" {
			return fmt.Errorf("no refresh_token in response (body=%s)", string(c.LastBody))
		}
		c.RefreshTok = tok
		return nil
	})

	sc.Step(`^I refresh with the saved refresh_token and form body:$`, func(body *godog.DocString) error {
		form := url.Values{}
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", c.RefreshTok)
		for line := range strings.SplitSeq(strings.TrimSpace(body.Content), "\n") {
			kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
			if len(kv) != 2 {
				continue
			}
			form.Set(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
		}
		c.DoForm("POST", "/oauth/token", form, false)
		return nil
	})

	sc.Step(`^I exchange the mfa_token with grant "([^"]+)" and form body:$`, func(grant string, body *godog.DocString) error {
		form := url.Values{}
		form.Set("grant_type", grant)
		form.Set("mfa_token", c.MFAToken)
		for line := range strings.SplitSeq(strings.TrimSpace(body.Content), "\n") {
			kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
			if len(kv) != 2 {
				continue
			}
			form.Set(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
		}
		c.DoForm("POST", "/oauth/token", form, false)
		return nil
	})

	sc.Step(`^I exchange the code without a verifier$`, func() error {
		code, err := codeFromLastLocation(c)
		if err != nil {
			return err
		}
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("client_id", "demo")
		form.Set("code", code)
		form.Set("redirect_uri", "https://app/cb")
		c.DoForm("POST", "/oauth/token", form, false)
		return nil
	})

	sc.Step(`^the access_token claim "([^"]+)" array contains "([^"]+)"$`, func(claim, item string) error {
		got, err := claimValueFromAccessToken(c.LastBody, claim)
		if err != nil {
			return err
		}
		if !got.IsArray() {
			return fmt.Errorf("claim %q is not an array (got %s)", claim, got.Raw)
		}
		for _, v := range got.Array() {
			if v.String() == item {
				return nil
			}
		}
		return fmt.Errorf("claim %q array does not contain %q (got %s)", claim, item, got.Raw)
	})

	sc.Step(`^I subscribe to /api/v2/events$`, func() error {
		return subscribeEvents(c, "", "", true, true)
	})
	sc.Step(`^I subscribe to /api/v2/events with query "([^"]+)"$`, func(query string) error {
		return subscribeEvents(c, query, "", true, true)
	})
	sc.Step(`^I subscribe to /api/v2/events with header "([^"]+): ([^"]+)"$`, func(k, v string) error {
		return subscribeEvents(c, "", k+": "+v, true, true)
	})
	sc.Step(`^I subscribe to /api/v2/events without a bearer$`, func() error {
		return subscribeEvents(c, "", "", false, false)
	})
	sc.Step(`^I attempt to subscribe to /api/v2/events$`, func() error {
		return subscribeEvents(c, "", "", true, false)
	})
	sc.Step(`^I attempt to subscribe to /api/v2/events with query "([^"]+)"$`, func(query string) error {
		return subscribeEvents(c, query, "", true, false)
	})
	sc.Step(`^I attempt to subscribe to /api/v2/events with header "([^"]+): ([^"]+)"$`, func(k, v string) error {
		return subscribeEvents(c, "", k+": "+v, true, false)
	})

	sc.Step(`^I push an event:$`, func(body *godog.DocString) error {
		return pushEvent(c, body.Content, true)
	})
	sc.Step(`^I attempt to push an event:$`, func(body *godog.DocString) error {
		return pushEvent(c, body.Content, false)
	})

	sc.Step(`^I expire the events replay buffer$`, func() error {
		return expireEvents(c, "")
	})
	sc.Step(`^I expire the events replay buffer before "([^"]+)"$`, func(cursor string) error {
		return expireEvents(c, cursor)
	})
	// An empty ?before= can't be spelled through the step above — its
	// regex needs a non-empty capture — and it is exactly the case the
	// endpoint rejects, so it gets its own phrase.
	sc.Step(`^I attempt to expire the events replay buffer with an empty before$`, func() error {
		attemptExpireEventsRaw(c, "?before=")
		return nil
	})
	// The "I expire" steps insist on a 200, which is what makes them
	// useful as Given-style setup. Rejections need the attempt form so
	// the scenario can assert on the status itself.
	sc.Step(`^I attempt to expire the events replay buffer before "([^"]+)"$`, func(cursor string) error {
		attemptExpireEventsRaw(c, "?before="+url.QueryEscape(cursor))
		return nil
	})

	sc.Step(`^the SSE stream delivers an event with id "([^"]+)" within (\d+)s$`,
		func(wantID string, seconds int) error {
			return streamDeliversID(c, wantID, time.Duration(seconds)*time.Second)
		})
	sc.Step(`^the SSE stream delivers events with ids "([^"]+)" within (\d+)s$`,
		func(wantIDs string, seconds int) error {
			return streamDeliversIDs(c, strings.Split(wantIDs, ","), time.Duration(seconds)*time.Second)
		})
	sc.Step(`^the SSE stream delivers no event within (\d+)s$`, func(seconds int) error {
		return streamDeliversNothing(c, time.Duration(seconds)*time.Second)
	})
}

// subscribeEvents opens a GET /api/v2/events subscription. query is
// the raw query string including the leading "?" (or empty), header
// is an extra "Key: Value" header (or empty), bearer controls whether
// the test's bearer token is attached, expect2xx makes the step fail
// when the response is non-200 (use false to assert on 401/410/400
// via "I receive a N response").
//
// On 2xx the open response is stashed in c.SSEResp so the matching
// "delivers" step reads frames from there — separate from c.LastResp,
// which subsequent push / assert steps overwrite.
// On 2xx it also waits for the ":connected" frame (sent only once the
// server has registered the subscriber), so events pushed by later
// steps cannot be lost. c.SSEReader owns the body from then on.
// On non-2xx the response is drained into LastResp / LastBody for
// "I receive a N response" + "the response body contains" assertions.
func subscribeEvents(c *Context, query, header string, bearer, expect2xx bool) error {
	req, err := http.NewRequestWithContext(context.Background(),
		http.MethodGet, c.BaseURL+"/api/v2/events"+query, nil)
	if err != nil {
		return err
	}
	if bearer {
		req.Header.Set("Authorization", "Bearer "+c.BearerTok)
	}
	if header != "" {
		if i := strings.Index(header, ": "); i > 0 {
			req.Header.Set(header[:i], header[i+2:])
		}
	}
	resp, err := c.client().Do(req) //nolint:bodyclose // SSE body stays open on 200; closed on non-2xx below or by the matching "delivers" step.
	if err != nil {
		return err
	}
	if resp.StatusCode/100 == 2 {
		c.SSEResp = resp
		c.SSEReader = bufio.NewReader(resp.Body)
		if err := awaitConnected(c.SSEReader, resp.Body, 5*time.Second); err != nil {
			_ = resp.Body.Close()
			return err
		}
		return nil
	}
	c.LastResp = resp
	c.LastBody, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if expect2xx {
		return fmt.Errorf("subscribe: status %d body %s", resp.StatusCode, string(c.LastBody))
	}
	return nil
}

// awaitConnected reads r until it has consumed the ":connected" frame
// (the ":connected" line through the blank line that ends the frame).
// The reads run in a goroutine so a silent server cannot block past
// timeout; on timeout the body is closed, which unblocks the goroutine.
func awaitConnected(r *bufio.Reader, body io.Closer, timeout time.Duration) error {
	res := make(chan error, 1)
	go func() {
		seen := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				res <- fmt.Errorf("subscribe: read :connected frame: %w", err)
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == ":connected":
				seen = true
			case line == "" && seen:
				res <- nil
				return
			}
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-res:
		return err
	case <-timer.C:
		_ = body.Close()
		<-res // Wait for the reader goroutine to exit.
		return fmt.Errorf("subscribe: no :connected frame within %s", timeout)
	}
}

// expireEvents POSTs /admin0/events/expire, optionally scoped to a
// cursor via ?before=. The response is stashed in LastResp / LastBody
// so a scenario can assert on the {"expired": N} count with the
// `the response JSON path "expired" equals "N"` step. Don't reach for
// "the response body contains" here — its regex can't hold the quotes
// a JSON field needs, and a bare number matches any digit in the body.
func expireEvents(c *Context, before string) error {
	query := ""
	if before != "" {
		query = "?before=" + url.QueryEscape(before)
	}
	attemptExpireEventsRaw(c, query)
	if c.LastResp.StatusCode != http.StatusOK {
		return fmt.Errorf("expire: status %d body %s", c.LastResp.StatusCode, string(c.LastBody))
	}
	return nil
}

// attemptExpireEventsRaw POSTs /admin0/events/expire with the query
// string verbatim and records the response without asserting on the
// status, so negative scenarios can check the 4xx themselves.
func attemptExpireEventsRaw(c *Context, query string) {
	c.Do("POST", "/admin0/events/expire"+query, "", false)
}

func pushEvent(c *Context, body string, expect202 bool) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		c.BaseURL+"/admin0/events", strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	c.LastResp = resp
	c.LastBody, _ = io.ReadAll(resp.Body)
	if expect202 && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("push: status %d body %s", resp.StatusCode, string(c.LastBody))
	}
	return nil
}

// streamDeliversIDs asserts that the given ids arrive in order, though
// other frames may sit between them. Asserting a single id cannot tell
// "replayed the window the caller asked for" from "replayed its first
// entry and stopped".
func streamDeliversIDs(c *Context, wantIDs []string, within time.Duration) error {
	deadline := time.After(within)
	r := c.SSEReader
	defer func() { _ = c.SSEResp.Body.Close() }()
	// Closed on return so the reader cannot park forever on a send
	// nobody will receive: closing the body wakes a reader blocked
	// inside ReadString, but not one blocked on the channel.
	done := make(chan struct{})
	defer close(done)
	lines := make(chan string, 64)
	go func() {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(lines)
				return
			}
			select {
			case lines <- line:
			case <-done:
				return
			}
		}
	}()
	next := 0
	for {
		select {
		case <-deadline:
			return fmt.Errorf("timeout waiting for id=%s (%d of %d delivered)",
				strings.TrimSpace(wantIDs[next]), next, len(wantIDs))
		case line, ok := <-lines:
			if !ok {
				return fmt.Errorf("stream closed before id=%s arrived",
					strings.TrimSpace(wantIDs[next]))
			}
			if strings.TrimSpace(line) == "id: "+strings.TrimSpace(wantIDs[next]) {
				next++
				if next == len(wantIDs) {
					return nil
				}
			}
		}
	}
}

// streamDeliversID is the one-frame case of streamDeliversIDs.
func streamDeliversID(c *Context, wantID string, within time.Duration) error {
	return streamDeliversIDs(c, []string{wantID}, within)
}

func streamDeliversNothing(c *Context, within time.Duration) error {
	deadline := time.After(within)
	r := c.SSEReader
	defer func() { _ = c.SSEResp.Body.Close() }()
	// Same reason as streamDeliversIDs: closing the body wakes a reader
	// inside ReadString, but not one parked on a send nobody receives.
	done := make(chan struct{})
	defer close(done)
	lines := make(chan string, 64)
	go func() {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(lines)
				return
			}
			select {
			case lines <- line:
			case <-done:
				return
			}
		}
	}()
	for {
		select {
		case <-deadline:
			return nil
		case line, ok := <-lines:
			if !ok {
				return nil
			}
			// Comment frames (`:keep-alive`) are fine; only actual
			// events (id:/event:/data:) would falsify the "no event"
			// expectation.
			if strings.HasPrefix(line, "id: ") {
				return fmt.Errorf("unexpected event delivered: %s", strings.TrimSpace(line))
			}
		}
	}
}

// codeFromLastLocation extracts the `code` query parameter from the Location
// header of the last response. Used to wire /authorize → /oauth/token in
// godog scenarios.
func codeFromLastLocation(c *Context) (string, error) {
	loc := c.LastResp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("no Location header on last response")
	}
	u, err := url.Parse(loc)
	if err != nil {
		return "", fmt.Errorf("parse Location: %w", err)
	}
	code := u.Query().Get("code")
	if code == "" {
		return "", fmt.Errorf("location %q has no code param", loc)
	}
	return code, nil
}

// fragmentIDTokenClaim reads the id_token from the fragment of the last
// response's Location header, decodes its payload without verifying, and
// returns the named claim as a string.
func fragmentIDTokenClaim(c *Context, claim string) (string, error) {
	loc := c.LastResp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		return "", fmt.Errorf("parse Location: %w", err)
	}
	frag, err := url.ParseQuery(u.EscapedFragment())
	if err != nil {
		return "", fmt.Errorf("parse fragment: %w", err)
	}
	tok := frag.Get("id_token")
	if tok == "" {
		return "", fmt.Errorf("location %q has no id_token in its fragment", loc)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("id_token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode payload: %w", err)
	}
	return gjson.GetBytes(payload, claim).String(), nil
}

// pkceS256Challenge returns the base64url(sha256(verifier)) S256 challenge for
// the given verifier — useful for scripting PKCE scenarios.
func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// claimValueFromAccessToken decodes the JWT payload from the access_token in
// the given JSON response body and returns the gjson Result for the named
// claim path.
func claimValueFromAccessToken(body []byte, claim string) (gjson.Result, error) {
	return claimValueFromToken(body, "access_token", claim)
}

// claimValueFromToken decodes the JWT payload from the named token field
// (access_token or id_token) of the given JSON response body and returns the
// gjson Result for claim.
func claimValueFromToken(body []byte, field, claim string) (gjson.Result, error) {
	tok := gjson.GetBytes(body, field).String()
	if tok == "" {
		return gjson.Result{}, fmt.Errorf("no %s in response", field)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return gjson.Result{}, fmt.Errorf("%s is not a JWT", field)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return gjson.Result{}, fmt.Errorf("decode payload: %w", err)
	}
	return gjson.GetBytes(payload, claim), nil
}

// splitTarget parses a "METHOD /path" string into its parts.
func splitTarget(target string) (method, path string, err error) {
	parts := strings.SplitN(target, " ", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("expected 'METHOD /path', got %q", target)
	}
	return parts[0], parts[1], nil
}

// expectationBody merges a "METHOD /path" target into a response docstring
// ({status, headers?, body?}) to form a POST /admin0/expectations payload of
// shape {method, path, response}.
func expectationBody(target, responseJSON string) (string, error) {
	method, path, err := splitTarget(target)
	if err != nil {
		return "", err
	}
	var resp any
	if strings.TrimSpace(responseJSON) != "" {
		if err := json.Unmarshal([]byte(responseJSON), &resp); err != nil {
			return "", fmt.Errorf("response json: %w", err)
		}
	} else {
		resp = map[string]any{}
	}
	payload := map[string]any{"method": method, "path": path, "response": resp}
	out, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// nestedExpectationBody merges a "METHOD /path" target into a full nested
// expectation docstring ({request?, response}) to produce a POST
// /admin0/expectations payload of shape {method, path, request?, response}.
func nestedExpectationBody(target, nestedJSON string) (string, error) {
	method, path, err := splitTarget(target)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(nestedJSON) == "" {
		return "", fmt.Errorf("expectation docstring must not be empty")
	}
	var nested map[string]any
	if err := json.Unmarshal([]byte(nestedJSON), &nested); err != nil {
		return "", fmt.Errorf("expectation json: %w", err)
	}
	nested["method"] = method
	nested["path"] = path
	out, err := json.Marshal(nested)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// savedPlaceholder matches {{name}} in a doc string.
var savedPlaceholder = regexp.MustCompile(`\{\{([^}]+)\}\}`)

// expandSaved replaces each {{name}} in s with its saved value.
func (c *Context) expandSaved(s string) (string, error) {
	var missing string
	s = savedPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		name := savedPlaceholder.FindStringSubmatch(m)[1]
		v, ok := c.SavedValues[name]
		if !ok && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("no saved value named %q", missing)
	}
	return s, nil
}

// parseFormDocString reads a DocString of "key=value" lines into form values.
func parseFormDocString(content string) url.Values {
	form := url.Values{}
	for line := range strings.SplitSeq(strings.TrimSpace(content), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) != 2 {
			continue
		}
		form.Set(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
	}
	return form
}

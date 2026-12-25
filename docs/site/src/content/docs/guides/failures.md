---
title: Make a call fail, hang or drop
description: Failure rules make an endpoint of auth0-mock answer with an error, wait, or close the connection, so you can test how your app reacts.
sidebar:
  order: 4
---

A failure rule makes one endpoint fail on purpose. Add it with `POST /admin0/faults`. It can answer with an error status, wait before the answer, or close the connection without one. It works on the Authentication API as well as the Management API, and it needs no stub. From release 0.237.0.

## A token refresh that fails once

Get a refresh token, then add a rule for the refresh grant only:

```bash
REFRESH_TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -d grant_type=password -d client_id=my-app -d username=alice@example.com -d password=x \
  -d 'scope=openid offline_access' | jq -r .refresh_token)

curl -s -X POST http://localhost:8080/admin0/faults \
  -H 'Content-Type: application/json' \
  -d '{"path":"/oauth/token","match":{"grant_type":"refresh_token"},"status":429,"headers":{"Retry-After":"1"},"body":{"error":"too_many_requests","error_description":"Slow down"},"times":1}'
```

The mock returns the rule with its `id`:

```json
{"id":"ad2e075d-5644-4900-801f-ffb0ad929123","path":"/oauth/token","match":{"grant_type":"refresh_token"},"status":429,"headers":{"Retry-After":"1"},"body":{"error":"too_many_requests","error_description":"Slow down"},"times":1}
```

The next refresh fails:

```bash
curl -s -i -X POST http://localhost:8080/oauth/token \
  -d grant_type=refresh_token -d client_id=my-app -d "refresh_token=$REFRESH_TOKEN"
```

```
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Retry-After: 1
Vary: Origin
X-Request-Id: a1b52b74-f893-4da2-a7de-bdca6db89db8
Date: Fri, 25 Dec 2026 12:50:08 GMT
Content-Length: 61

{"error":"too_many_requests","error_description":"Slow down"}
```

The one after that works, because `times` was 1:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/oauth/token \
  -d grant_type=refresh_token -d client_id=my-app -d "refresh_token=$REFRESH_TOKEN"
```

```
200
```

A rule that sets `status` or `drop` takes the call before the endpoint sees it. Nothing changes in the mock, so the refresh token above is not used up by the failed call.

## A slow answer

`delay` waits, then the normal answer follows. Use it to test your timeouts.

```bash
curl -s -X POST http://localhost:8080/admin0/faults \
  -H 'Content-Type: application/json' \
  -d '{"path":"/.well-known/jwks.json","delay":"3s","times":1}'

curl -s -o /dev/null -w '%{http_code} after %{time_total}s\n' http://localhost:8080/.well-known/jwks.json
```

```
200 after 3.014684s
```

The first command prints the rule, as above. A delay can be longer than `WRITE_TIMEOUT`. It does not end early when the mock shuts down: `SHUTDOWN_TIMEOUT` (default `5s`) limits the wait.

If your app gives up first, the endpoint never runs, the call still counts for `times`, and the traffic log shows `fault` with status 0.

## A dropped connection

`drop` closes the connection without an answer, like a server or a network that fails halfway.

```bash
curl -s -X POST http://localhost:8080/admin0/faults \
  -H 'Content-Type: application/json' \
  -d '{"path":"/.well-known/jwks.json","drop":true,"times":1}'

curl -sS http://localhost:8080/.well-known/jwks.json
```

```
curl: (52) Empty reply from server
```

The same call works again:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/.well-known/jwks.json
```

```
200
```

## One Management API operation

A route template covers every ID. The rule answers before the mock checks the token, so this call needs none.

```bash
curl -s -X POST http://localhost:8080/admin0/faults \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/{id}","status":503,"body":{"statusCode":503,"error":"Service Unavailable","message":"Try again later"}}'

curl -s -i "http://localhost:8080/api/v2/users/auth0%7C123"
```

```
HTTP/1.1 503 Service Unavailable
Content-Type: application/json
Vary: Origin
X-Request-Id: 48a70ae4-0ad2-478b-abbe-1b12f1743e68
Date: Fri, 25 Dec 2026 12:50:11 GMT
Content-Length: 76

{"statusCode":503,"error":"Service Unavailable","message":"Try again later"}
```

This rule has no `times`, so it stays until you delete it or reset the mock:

```bash
curl -s -X DELETE http://localhost:8080/admin0/faults
```

## Rule fields

| Field | Meaning |
|---|---|
| `path` | Required. A concrete path (`/oauth/token`, `/api/v2/users/auth0\|123`) or a route template as the mock serves it (`/api/v2/users/{id}`). Write a slash inside an ID as `%2F` |
| `method` | One HTTP method. If you leave it out, the rule covers every method the mock serves on that path |
| `match` | Query or body fields the call must carry, each with exactly this value. Body fields are read from a form, or from the top level of a JSON object |
| `status` | From 200 to 599. Answered in place of the real response |
| `headers`, `body` | Only with `status`. `body` is any JSON value. Without it the answer has an empty body |
| `delay` | A Go duration above zero, such as `"3s"`. Without `status` or `drop` the normal answer follows |
| `drop` | `true` closes the connection without an answer. Not together with `status`, `headers` or `body` |
| `times` | How many calls the rule applies to. If you leave it out or set it to 0, the rule stays until you delete it or reset the mock |

Set at least one of `status`, `delay` and `drop`. The mock sets `id`, and refuses a request that holds it or any unknown field.

`GET /admin0/faults` lists the rules, `DELETE /admin0/faults/{id}` removes one and `DELETE /admin0/faults` removes all. `POST /admin0/reset` removes them too. Each [namespace](/auth0-mock/guides/parallel-tests/) has its own rules.

A path the mock does not serve gets a 400, so a typo does not become a rule that never fires:

```bash
curl -s -X POST http://localhost:8080/admin0/faults \
  -H 'Content-Type: application/json' -d '{"path":"/oauth/tokens","status":500}'
```

```json
{"statusCode":400,"error":"Bad Request","message":"the mock does not serve /oauth/tokens","errorCode":"invalid_path"}
```

A rule for an `/admin0` path is always refused, so you can always remove your rules. A rule for `/healthz` or `/readyz` works only outside namespaces. Inside a namespace the mock refuses it with a 400.

## Things to know

- **The newest rule wins**, and one rule applies per call. To script a sequence, register the last answer first. For a 429 and then a 500, add the 500 rule with `times: 1`, then the 429 rule with `times: 1`.
- **Go's `http.Client` can hide a drop.** On an HTTP/1.1 connection that already served a request, Go sends `GET`, `HEAD`, `OPTIONS`, `TRACE` and requests with an `Idempotency-Key` or `X-Idempotency-Key` header again. With `times: 1` the second attempt gets the normal answer and your code sees no error. Other requests, the first request on a connection and HTTP/2 get the error. To see the error on a request that is sent again, leave `times` out and delete the rule afterwards.
- **The web UI reads the key list too.** Opening Mock settings or decoding a token there calls `/.well-known/jwks.json`, and that call counts for `times`.
- **`match` does not see a client ID sent as Basic credentials.** It reads only the query and the body.

## From Go

The first example with the [Go SDK](/auth0-mock/guides/go-sdk/):

```go
package app_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/sergiught/auth0-mock/pkg/auth0mock"
	"github.com/sergiught/auth0-mock/pkg/auth0mock/auth0mocktest"
)

func TestRefreshFailsOnce(t *testing.T) {
	const mock = "http://localhost:8080"
	c, err := auth0mock.NewClient(mock)
	if err != nil {
		t.Fatal(err)
	}
	auth0mocktest.ResetOnCleanup(t, c)

	token := func(form url.Values) (int, string) {
		resp, err := http.PostForm(mock+"/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body.RefreshToken
	}

	_, refreshToken := token(url.Values{
		"grant_type": {"password"}, "client_id": {"my-app"},
		"username": {"alice@example.com"}, "password": {"x"}, "scope": {"openid offline_access"},
	})

	_, err = c.Faults.Add(t.Context(), auth0mock.FaultRule{
		Path:    "/oauth/token",
		Match:   map[string]string{"grant_type": "refresh_token"},
		Status:  http.StatusTooManyRequests,
		Headers: map[string]string{"Retry-After": "1"},
		Body:    map[string]string{"error": "too_many_requests", "error_description": "Slow down"},
		Times:   1,
	})
	if err != nil {
		t.Fatal(err)
	}

	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"my-app"}, "refresh_token": {refreshToken}}
	for _, want := range []int{http.StatusTooManyRequests, http.StatusOK} {
		if got, _ := token(refresh); got != want {
			t.Fatalf("got %d, want %d", got, want)
		}
	}
}
```

The `token` helper stands in for your app. Point your app at the mock and let it make the calls.

## See what a rule did

A call that a rule answered or dropped has the outcome `fault` in the traffic log. Status 0 means no answer was sent. The [web UI](/auth0-mock/guides/web-ui/) shows such a call as "dropped". Calls to `/healthz` and `/readyz` are never in the log. These are the three failed calls from the examples above:

```bash
curl -s http://localhost:8080/admin0/traffic \
  | jq -c '.entries[] | select(.outcome=="fault") | {method,path,status,outcome}'
```

```
{"method":"POST","path":"/oauth/token","status":429,"outcome":"fault"}
{"method":"GET","path":"/.well-known/jwks.json","status":0,"outcome":"fault"}
{"method":"GET","path":"/api/v2/users/auth0|123","status":503,"outcome":"fault"}
```

The slow call is not listed: it got the normal answer.

## When to use something else

- Use a [stub](/auth0-mock/guides/stubbing/) when a Management API call should return an error your test can rely on to match Auth0's spec. A stub is checked against the spec, can match the request body and counts its hits. A failure rule is sent as you wrote it. See [Test retries](/auth0-mock/guides/stubbing/#test-retries-429-then-200).
- Use an [authorize error rule](/auth0-mock/guides/login-flows/#test-login-errors) when `/authorize` should send the user back to your app with an OAuth error. A failure rule answers in place of `/authorize` and does not redirect.

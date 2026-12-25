Feature: Expectation registration and lookup
  As a developer using auth0-mock
  I want to register canned responses for Auth0 Mgmt API endpoints
  So that my tests are deterministic

  Scenario: Concrete URL expectation returns the registered body
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "GET /api/v2/users/auth0|123" with response:
      """
      {"status":200,"body":{"user_id":"auth0|123","email":"a@x"}}
      """
    When I send "GET /api/v2/users/auth0|123" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "user_id" equals "auth0|123"
    And the response JSON path "email" equals "a@x"

  Scenario: Registered headers come through on the response
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "GET /api/v2/users/auth0|h" with response:
      """
      {"status":200,"headers":{"X-RateLimit-Limit":"50"},"body":{"user_id":"auth0|h","email":"h@x"}}
      """
    When I send "GET /api/v2/users/auth0|h" with a valid bearer
    Then I receive a 200 response
    And the response header "X-RateLimit-Limit" equals "50"

  Scenario: Expectation body violating the response schema is rejected
    Given the mock is running
    When I attempt to register an expectation for "GET /api/v2/users/auth0|bad" with response:
      """
      {"status":200,"body":"not-an-object"}
      """
    Then I receive a 400 response
    And the response body contains "invalid_match"

  Scenario: Expectation with status not declared by the spec is rejected
    Given the mock is running
    When I attempt to register an expectation for "GET /api/v2/users/auth0|undeclared" with response:
      """
      {"status":418,"body":{"user_id":"x","email":"y"}}
      """
    Then I receive a 400 response

  Scenario: An error expectation carries Auth0's error envelope
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "GET /api/v2/users/auth0|missing" with response:
      """
      {"status":404,"body":{"statusCode":404,"error":"Not Found","message":"The user does not exist.","errorCode":"inexistent_user"}}
      """
    When I send "GET /api/v2/users/auth0|missing" with a valid bearer
    Then I receive a 404 response
    And the response JSON path "errorCode" equals "inexistent_user"

  Scenario: An error body that isn't Auth0's error envelope is rejected
    Given the mock is running
    When I attempt to register an expectation for "GET /api/v2/users/auth0|typo" with response:
      """
      {"status":404,"body":{"statusCode":404,"error":"Not Found","mesage":"typo"}}
      """
    Then I receive a 400 response
    And the response body contains "mesage"

  Scenario: Expectation with missing status field is rejected
    Given the mock is running
    When I attempt to register an expectation for "GET /api/v2/users/auth0|nostatus" with response:
      """
      {"body":{"user_id":"x","email":"y"}}
      """
    Then I receive a 400 response
    And the response body contains "status is required"

  Scenario: Expectation for an unknown operation is rejected
    Given the mock is running
    When I attempt to register an expectation for "GET /api/v2/not-a-real-endpoint" with response:
      """
      {"status":200,"body":{}}
      """
    Then I receive a 400 response
    And the response body contains "unknown_operation"

  Scenario: A request-body matcher routes to a specific response
    Given the mock is running
    And I have a valid bearer token
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"a@x"}},"response":{"status":201,"body":{"user_id":"auth0|a","email":"a@x"}}}
      """
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"b@x"}},"response":{"status":201,"body":{"user_id":"auth0|b","email":"b@x"}}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"b@x","connection":"Username-Password-Authentication"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|b"

  Scenario: A request-matched expectation beats a catch-all
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"body":{"user_id":"auth0|catchall"}}
      """
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"specific@x"}},"response":{"status":201,"body":{"user_id":"auth0|specific"}}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"specific@x","connection":"Username-Password-Authentication"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|specific"

  Scenario: A request the specific matcher rejects falls back to the catch-all
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"body":{"user_id":"auth0|catchall"}}
      """
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"specific@x"}},"response":{"status":201,"body":{"user_id":"auth0|specific"}}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"someone-else@x","connection":"Username-Password-Authentication"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|catchall"

  Scenario: A request matcher with unknown fields is rejected at registration
    Given the mock is running
    When I attempt to register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"hello":"hola"}},"response":{"status":201,"body":{"user_id":"auth0|x"}}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"

  Scenario: A misspelled stub field is rejected at registration
    Given the mock is running
    When I attempt to register the expectation "GET /api/v2/users":
      """
      {"request":{"querry":{"q":"email:found@x"}},"response":{"status":200,"body":[]}}
      """
    Then I receive a 400 response
    And the response body contains "querry"

  Scenario: A query-parameter matcher routes to a specific response
    Given the mock is running
    And I have a valid bearer token
    And I register the expectation "GET /api/v2/users":
      """
      {"request":{"query":{"q":"email:found@x"}},"response":{"status":200,"body":[{"user_id":"auth0|found"}]}}
      """
    When I send "GET /api/v2/users?q=email:found@x" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.user_id" equals "auth0|found"

  Scenario: A query matcher accepts any value of a repeated key, and a list needs every value
    Given the mock is running
    And I have a valid bearer token
    And I register the expectation "GET /api/v2/users":
      """
      {"request":{"query":{"fields":"email"}},"response":{"status":200,"body":[{"user_id":"auth0|single"}]}}
      """
    And I register the expectation "GET /api/v2/users":
      """
      {"request":{"query":{"fields":["name","nickname"]}},"response":{"status":200,"body":[{"user_id":"auth0|list"}]}}
      """
    When I send "GET /api/v2/users?fields=name&fields=email" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.user_id" equals "auth0|single"
    When I send "GET /api/v2/users?fields=nickname&fields=x&fields=name" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.user_id" equals "auth0|list"
    When I send "GET /api/v2/users?fields=name" with a valid bearer
    Then I receive a 404 response

  Scenario: A query matcher list that is empty or holds a non-string is rejected
    Given the mock is running
    When I attempt to register the expectation "GET /api/v2/users":
      """
      {"request":{"query":{"fields":[]}},"response":{"status":200,"body":[]}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"
    When I attempt to register the expectation "GET /api/v2/users":
      """
      {"request":{"query":{"fields":["a",1]}},"response":{"status":200,"body":[]}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"

  Scenario: An absent matcher only matches when the field is not in the request
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"body":{"user_id":"auth0|catchall"}}
      """
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"absent":["body.password"]},"response":{"status":201,"body":{"user_id":"auth0|nopassword"}}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"a@x","connection":"Username-Password-Authentication"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|nopassword"
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"a@x","connection":"Username-Password-Authentication","password":"s3cret"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|catchall"

  Scenario: Arrays contains lets a body array carry extra items in any order
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"body":{"user_id":"auth0|catchall"}}
      """
    And I register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"app_metadata":{"roles":["admin"]}},"arrays":"contains"},"response":{"status":201,"body":{"user_id":"auth0|admin"}}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"a@x","connection":"Username-Password-Authentication","app_metadata":{"roles":["viewer","admin"]}}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|admin"
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"a@x","connection":"Username-Password-Authentication","app_metadata":{"roles":["viewer"]}}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" equals "auth0|catchall"

  Scenario: An unknown arrays mode is rejected
    Given the mock is running
    When I attempt to register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"a@x"},"arrays":"all"},"response":{"status":201,"body":{"user_id":"auth0|x"}}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"

  Scenario: An absent path that is malformed or also required is rejected
    Given the mock is running
    When I attempt to register the expectation "POST /api/v2/users":
      """
      {"request":{"absent":["password"]},"response":{"status":201,"body":{"user_id":"auth0|x"}}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"
    When I attempt to register the expectation "POST /api/v2/users":
      """
      {"request":{"body":{"email":"a@x"},"absent":["body.email"]},"response":{"status":201,"body":{"user_id":"auth0|x"}}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_request_match"

  Scenario: A sequenced stub answers in order and repeats its last answer
    Given the mock is running
    And I have a valid bearer token
    And I register the expectation "GET /api/v2/users/auth0|retry":
      """
      {"response":{"status":429,"headers":{"Retry-After":"0"},"body":{"statusCode":429,"error":"Too Many Requests","message":"slow down"}},"then":[{"status":429,"body":{"statusCode":429,"error":"Too Many Requests","message":"slow down"}},{"status":200,"body":{"user_id":"auth0|retry","email":"r@x"}}]}
      """
    When I send "GET /api/v2/users/auth0|retry" with a valid bearer
    Then I receive a 429 response
    And the response header "Retry-After" equals "0"
    When I send "GET /api/v2/users/auth0|retry" with a valid bearer
    Then I receive a 429 response
    And the response header "Retry-After" does not exist
    When I send "GET /api/v2/users/auth0|retry" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "user_id" equals "auth0|retry"
    When I send "GET /api/v2/users/auth0|retry" with a valid bearer
    Then I receive a 200 response

  Scenario: A sequence entry that violates the schema is rejected
    Given the mock is running
    When I attempt to register the expectation "GET /api/v2/users/auth0|badseq":
      """
      {"response":{"status":200,"body":{"user_id":"auth0|badseq","email":"b@x"}},"then":[{"status":200,"body":"not-an-object"}]}
      """
    Then I receive a 400 response
    And the response body contains "then[0]"

  Scenario: Templated POST /users returns a fresh id each call
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"template":true,"headers":{"Location":"/api/v2/users/auth0|{{uuid}}"},"body":{"user_id":"auth0|{{uuid}}","email":"{{body.email}}","email_verified":"{{body.email_verified}}","created_at":"{{now}}","identities":[{"provider":"auth0","user_id":"{{uuid}}","connection":"{{body.connection}}","isSocial":false}]}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"first@x.test","email_verified":true,"connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 201 response
    And I save the response JSON path "user_id" as "first"
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"second@x.test","email_verified":false,"connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" does not equal the saved "first"
    And the response JSON path "email" equals "second@x.test"
    And the response JSON path "identities.0.user_id" exists

  Scenario: Templated POST /users leaves out a field the request omitted
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"template":true,"body":{"user_id":"auth0|{{uuid}}","email":"{{body.email}}","email_verified":"{{body.email_verified}}","created_at":"{{now}}"}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"nov@x.test","connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 201 response
    And the response JSON path "email" equals "nov@x.test"
    And the response JSON path "email_verified" does not exist

  Scenario: Templated created_at follows a frozen clock
    Given the mock is running
    When I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    Then I receive a 204 response
    Given I have a valid bearer token
    And I register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"template":true,"body":{"user_id":"auth0|t","email":"t@x.test","created_at":"{{now}}"}}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"t@x.test","connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 201 response
    And the response JSON path "created_at" equals "2030-01-01T00:00:00.000Z"

  Scenario: Templated path parameter is echoed
    Given the mock is running
    And I have a valid bearer token
    And I register an expectation for "GET /api/v2/users/{id}" with response:
      """
      {"status":200,"template":true,"body":{"user_id":"{{path.id}}","email":"p@x.test"}}
      """
    When I send "GET /api/v2/users/auth0|7" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "user_id" equals "auth0|7"

  Scenario: A then sequence mixes templated and fixed answers
    Given the mock is running
    And I have a valid bearer token
    And I register the expectation "POST /api/v2/users":
      """
      {"response":{"status":201,"template":true,"body":{"user_id":"auth0|{{uuid}}","email":"{{body.email}}"}},"then":[{"status":409,"body":{"statusCode":409,"error":"Conflict","message":"The user already exists."}}]}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"seq@x.test","connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 201 response
    And the response JSON path "email" equals "seq@x.test"
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"seq@x.test","connection":"Username-Password-Authentication","password":"Passw0rd!"}
      """
    Then I receive a 409 response
    And the response JSON path "message" equals "The user already exists."

  Scenario: Unknown placeholder is rejected
    Given the mock is running
    When I attempt to register an expectation for "POST /api/v2/users" with response:
      """
      {"status":201,"template":true,"body":{"user_id":"{{nope}}","email":"x@x.test"}}
      """
    Then I receive a 400 response
    And the response body contains "invalid_template"

Feature: Failure rules
  As a developer using auth0-mock
  I want to make an endpoint fail, hang or drop the connection
  So I can test how my application copes

  Background:
    Given the mock is running
    And I have a valid bearer token

  Scenario: A token refresh fails once with 429 and then works
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    Then I receive a 200 response
    When I save the refresh_token from the response
    And I POST "/admin0/faults" with body:
      """
      {"path":"/oauth/token","match":{"grant_type":"refresh_token"},"status":429,
       "headers":{"Retry-After":"1"},"body":{"error":"too_many_requests"},"times":1}
      """
    Then I receive a 201 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=demo
      client_secret=x
      audience=https://mock/api/v2/
      """
    Then I receive a 200 response
    When I refresh with the saved refresh_token and form body:
      """
      client_id=demo
      """
    Then I receive a 429 response
    And the response header "Retry-After" equals "1"
    And the response JSON path "error" equals "too_many_requests"
    When I refresh with the saved refresh_token and form body:
      """
      client_id=demo
      """
    Then I receive a 200 response
    And the response JSON path "access_token" exists

  Scenario: A rule on a route template fails every ID
    Given I register an expectation for "GET /api/v2/users/auth0|a" with response:
      """
      {"status":200,"body":{"user_id":"auth0|a","email":"a@x"}}
      """
    When I POST "/admin0/faults" with body:
      """
      {"method":"GET","path":"/api/v2/users/{id}","status":503}
      """
    Then I receive a 201 response
    When I send "GET /api/v2/users/auth0|a" with a valid bearer
    Then I receive a 503 response
    When I send "GET /api/v2/users/auth0|b" with a valid bearer
    Then I receive a 503 response

  Scenario: A dropped JWKS call gets no answer
    When I POST "/admin0/faults" with body:
      """
      {"path":"/.well-known/jwks.json","drop":true,"times":1}
      """
    Then I receive a 201 response
    When I send "GET /.well-known/jwks.json" and the connection is dropped
    Then the traffic log eventually has JSON path "entries.#(path==\"/.well-known/jwks.json\").outcome" equal to "fault"
    And the traffic log eventually has JSON path "entries.#(path==\"/.well-known/jwks.json\").status" equal to "0"
    When I send "GET /.well-known/jwks.json" without a bearer
    Then I receive a 200 response

  Scenario: A reset removes the rules
    When I POST "/admin0/faults" with body:
      """
      {"path":"/.well-known/jwks.json","status":500}
      """
    And I send "GET /.well-known/jwks.json" without a bearer
    Then I receive a 500 response
    When I reset all mock state
    And I send "GET /.well-known/jwks.json" without a bearer
    Then I receive a 200 response
    When I send "GET /admin0/faults" without a bearer
    Then the response JSON path "rules.#" equals "0"

  Scenario: A path the mock does not serve is refused
    When I POST "/admin0/faults" with body:
      """
      {"path":"/oauth/tokens","status":500}
      """
    Then I receive a 400 response
    And the response JSON path "errorCode" equals "invalid_path"
    And the response JSON path "message" equals "the mock does not serve /oauth/tokens"

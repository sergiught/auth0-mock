Feature: Traffic log
  As a developer using auth0-mock
  I want to see every request the mock served
  So I can inspect what my application sent and what came back

  Background:
    Given the mock is running
    And I have a valid bearer token

  Scenario: An auth call is recorded with its grant type and redacted secret
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=traffic-client
      client_secret=s3cret
      audience=https://mock/api/v2/
      """
    Then I receive a 200 response
    When I send "GET /admin0/traffic?limit=1" without a bearer
    Then I receive a 200 response
    And the response JSON path "entries.0.kind" equals "auth"
    And the response JSON path "entries.0.grantType" equals "client_credentials"
    And the response body does not contain "s3cret"

  Scenario: An unmatched Management API call is recorded with its near misses
    Given I register the expectation "PATCH /api/v2/users/auth0|t1":
      """
      {"request":{"body":{"blocked":true}},"response":{"status":200,"body":{"user_id":"auth0|t1","email":"t@x"}}}
      """
    When I send "PATCH /api/v2/users/auth0|t1" with body and a valid bearer:
      """
      {"blocked":false}
      """
    Then I receive a 404 response
    When I send "GET /admin0/traffic?limit=1" without a bearer
    Then the response JSON path "entries.0.outcome" equals "no_match"
    And the response JSON path "entries.0.nearMisses.0.differences.0.field" equals "body.blocked"

  Scenario: A global reset is recorded but does not clear the log
    When I reset all mock state
    And I send "GET /admin0/traffic?limit=1" without a bearer
    Then the response JSON path "entries.0.label" equals "reset"
    And the response JSON path "entries.0.path" equals "/admin0/reset"

  Scenario: The log can be cleared
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=traffic-client
      client_secret=s3cret
      audience=https://mock/api/v2/
      """
    And I DELETE "/admin0/traffic"
    Then I receive a 204 response
    When I send "GET /admin0/traffic" without a bearer
    Then the response JSON path "entries.#" equals "0"

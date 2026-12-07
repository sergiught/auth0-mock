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
    Then the traffic log eventually has JSON path "entries.#(clientId==\"traffic-client\").kind" equal to "auth"
    And the traffic log eventually has JSON path "entries.#(clientId==\"traffic-client\").grantType" equal to "client_credentials"
    When I send "GET /admin0/traffic" without a bearer
    Then the response body does not contain "s3cret"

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
    Then the traffic log eventually has JSON path "entries.#(outcome==\"no_match\").nearMisses.0.differences.0.field" equal to "body.blocked"

  Scenario: A global reset is recorded but does not clear the log
    When I reset all mock state
    Then the traffic log eventually has JSON path "entries.#(label==\"reset\").path" equal to "/admin0/reset"
    And the traffic log eventually has JSON path "entries.#(path==\"/oauth/token\").kind" equal to "auth"

  Scenario: The log can be cleared
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=traffic-client
      client_secret=s3cret
      audience=https://mock/api/v2/
      """
    Then the traffic log eventually has JSON path "entries.#(path==\"/oauth/token\")#|#" equal to "2"
    When I DELETE "/admin0/traffic"
    Then I receive a 204 response
    When I send "GET /admin0/traffic" without a bearer
    Then the response JSON path "entries.#" equals "0"

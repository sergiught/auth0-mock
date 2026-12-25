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

  # Every scenario shares one log that a reset does not clear, so each of the
  # filter scenarios below uses a client_id of its own.
  Scenario: One refresh is one entry for the refresh_token grant
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=refresh-once
      username=jane@example.com
      password=x
      scope=openid offline_access
      """
    Then I receive a 200 response
    And I save the refresh_token from the response
    When I refresh with the saved refresh_token and form body:
      """
      client_id=refresh-once
      """
    Then I receive a 200 response
    When I send "GET /admin0/traffic?grantType=refresh_token&clientId=refresh-once" without a bearer
    Then the response JSON path "entries.#" equals "1"

  Scenario: A failed token call is found by path and status
    When I post to "/oauth/token" with form body:
      """
      grant_type=nonsense
      client_id=failed-call
      """
    Then I receive a 400 response
    # The same client also has a call that succeeds, and one that fails with
    # the same status on another path.
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=failed-call
      client_secret=s3cret
      audience=https://mock/api/v2/
      """
    Then I receive a 200 response
    When I post to "/oauth/device/code" with body:
      """
      {"client_id":"failed-call","audience":5}
      """
    Then I receive a 400 response
    When I send "GET /admin0/traffic?path=/oauth/token&status=400&clientId=failed-call" without a bearer
    Then the response JSON path "entries.#" equals "1"
    And the response JSON path "entries.0.error" equals "unsupported_grant_type"

  Scenario: A misspelled filter is refused
    When I send "GET /admin0/traffic?granttype=refresh_token" without a bearer
    Then I receive a 400 response
    And the response JSON path "errorCode" equals "invalid_query"

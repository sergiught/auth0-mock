Feature: Signing key rotation
  POST /admin0/signing-key/rotate makes a new key sign tokens, so tests can
  check that an app fetches the JWKS again.

  Background:
    Given the mock is running
    And I reset all mock state

  Scenario: An old token still works after a rotation
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=demo
      client_secret=x
      audience=http://example/api/v2/
      """
    And I save the access_token as my bearer
    And I send "POST /admin0/signing-key/rotate" without a bearer
    Then I receive a 200 response
    And the response JSON path "published.#" equals "2"
    When I send "GET /userinfo" with a valid bearer
    Then I receive a 200 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=demo
      client_secret=x
      audience=http://example/api/v2/
      """
    Then the access_token verifies against the published JWKS

  Scenario: An old token is refused after a revoke
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=demo
      client_secret=x
      audience=http://example/api/v2/
      """
    And I save the access_token as my bearer
    And I post to "/admin0/signing-key/rotate" with body:
      """
      {"revokePrevious":true}
      """
    Then I receive a 200 response
    And the response JSON path "published.#" equals "1"
    When I send "GET /userinfo" with a valid bearer
    Then I receive a 401 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=demo
      client_secret=x
      audience=http://example/api/v2/
      """
    Then the access_token verifies against the published JWKS

  Scenario: A reset restores the first key
    When I send "GET /.well-known/jwks.json" without a bearer
    And I save the response body
    And I send "POST /admin0/signing-key/rotate" without a bearer
    Then I receive a 200 response
    And the response JSON path "published.#" equals "2"
    When I reset all mock state
    And I send "GET /.well-known/jwks.json" without a bearer
    Then the response body equals the saved body

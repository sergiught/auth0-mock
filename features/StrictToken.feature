Feature: Strict /oauth/token mode

  Scenario: Strict mode rejects a reused code
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid%20offline_access" without a bearer
    And I save the code from the redirect as "c1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=demo
      code={{c1}}
      redirect_uri=https://app/cb
      """
    And I receive a 200 response
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=demo
      code={{c1}}
      redirect_uri=https://app/cb
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Invalid authorization code"

  Scenario: Strict mode rejects a different redirect_uri
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid%20offline_access" without a bearer
    And I save the code from the redirect as "c1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=demo
      code={{c1}}
      redirect_uri=https://other/cb
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Invalid authorization code"

  Scenario: Strict mode rejects a different client_id
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid%20offline_access" without a bearer
    And I save the code from the redirect as "c1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=other
      code={{c1}}
      redirect_uri=https://app/cb
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Invalid authorization code"

  Scenario: Strict mode omits refresh_token without offline_access
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid
      """
    Then I receive a 200 response
    And the response JSON path "refresh_token" does not exist

  Scenario: Strict mode issues refresh_token with offline_access
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    Then I receive a 200 response
    And the response JSON path "refresh_token" exists

  Scenario: Lenient mode accepts a reused code
    Given the mock is running
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid%20offline_access" without a bearer
    And I save the code from the redirect as "c1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=demo
      code={{c1}}
      redirect_uri=https://app/cb
      """
    And I receive a 200 response
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=demo
      code={{c1}}
      redirect_uri=https://app/cb
      """
    Then I receive a 200 response

  Scenario: Lenient mode issues refresh_token without offline_access
    Given the mock is running
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid
      """
    Then I receive a 200 response
    And the response JSON path "refresh_token" exists

  Scenario: Strict mode rejects a rotated refresh token and its successor
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    And I save the response JSON path "refresh_token" as "rt1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    And I receive a 200 response
    And I save the response JSON path "refresh_token" as "rt2"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    And I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Unknown or invalid refresh token."
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt2}}
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Unknown or invalid refresh token."

  Scenario: Strict mode revoke ends the refresh token chain
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    And I save the response JSON path "refresh_token" as "rt1"
    And I post to "/oauth/revoke" with form body using saved values:
      """
      client_id=demo
      token={{rt1}}
      """
    And I receive a 200 response
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Unknown or invalid refresh token."

  Scenario: Strict mode wrong client does not burn the refresh token
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    And I save the response JSON path "refresh_token" as "rt1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=other
      refresh_token={{rt1}}
      """
    And I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response body contains "is different than the one sent in the request (other)."
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    Then I receive a 200 response

  Scenario: Strict mode rejects an unknown refresh token
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token=nope
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Unknown or invalid refresh token."

  Scenario: Lenient mode accepts a refresh token twice
    Given the mock is running
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    And I save the response JSON path "refresh_token" as "rt1"
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    And I receive a 200 response
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    Then I receive a 200 response

  Scenario: Lenient mode ignores revoke
    Given the mock is running
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid offline_access
      """
    And I save the response JSON path "refresh_token" as "rt1"
    And I post to "/oauth/revoke" with form body using saved values:
      """
      client_id=demo
      token={{rt1}}
      """
    And I receive a 200 response
    And I post to "/oauth/token" with form body using saved values:
      """
      grant_type=refresh_token
      client_id=demo
      refresh_token={{rt1}}
      """
    Then I receive a 200 response

  Scenario: Strict mode leaves the email out without the email scope
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid&login_hint=alice@example.com" without a bearer
    And I exchange the code without a verifier
    Then I receive a 200 response
    And the id_token claim "sub" equals "alice@example.com"
    And the id_token claim "email" equals ""
    And I save the access_token as my bearer
    And I send "GET /userinfo" with a valid bearer
    And I receive a 200 response
    And the response JSON path "sub" equals "alice@example.com"
    And the response JSON path "email" does not exist

  Scenario: Strict mode gives the email with the email scope
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=openid%20email&login_hint=alice@example.com" without a bearer
    And I exchange the code without a verifier
    Then I receive a 200 response
    And the id_token claim "email" equals "alice@example.com"
    And I save the access_token as my bearer
    And I send "GET /userinfo" with a valid bearer
    And I receive a 200 response
    And the response JSON path "email" equals "alice@example.com"

  Scenario: Strict mode gives no ID token without openid
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I send "GET /authorize?client_id=demo&redirect_uri=https://app/cb&response_type=code&scope=email&login_hint=alice@example.com" without a bearer
    And I exchange the code without a verifier
    Then I receive a 200 response
    And the response JSON path "id_token" does not exist
    And I save the access_token as my bearer
    And I send "GET /userinfo" with a valid bearer
    And I receive a 200 response
    And the response JSON path "sub" does not exist
    And the response JSON path "email" does not exist

  Scenario: Strict mode widens a password login that asks only for openid
    Given the mock is running with TOKEN_ENDPOINT_STRICT
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=ignored
      scope=openid
      """
    Then I receive a 200 response
    And the response JSON path "scope" equals "openid profile email address phone"
    And the id_token claim "email" equals "alice@example.com"

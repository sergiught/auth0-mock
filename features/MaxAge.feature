Feature: max_age
  An app sends max_age on /authorize to say how old a login may be. A session
  with an older login is not reused.

  Scenario: A login older than max_age is made again
    Given the mock is running
    And I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n1&login_hint=auth0%7Calice" without a bearer
    Then I receive a 302 response
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n2&login_hint=auth0%7Calice&max_age=300" without a bearer
    Then I receive a 302 response
    And the redirect fragment id_token claim "sub" equals "auth0|alice"
    And the redirect fragment id_token claim "auth_time" equals "1893456600"

  Scenario: A login younger than max_age is kept
    Given the mock is running
    And I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n1&login_hint=auth0%7Calice" without a bearer
    Then I receive a 302 response
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n2&login_hint=auth0%7Calice&max_age=3600" without a bearer
    Then I receive a 302 response
    And the redirect fragment id_token claim "sub" equals "auth0|alice"
    And the redirect fragment id_token claim "auth_time" equals "1893456000"

  Scenario: A silent request with an old login is login_required
    Given the mock is running
    And I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n1&login_hint=auth0%7Calice" without a bearer
    Then I receive a 302 response
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n2&prompt=none&max_age=300" without a bearer
    Then I receive a 302 response
    And the response Location header contains "error=login_required"

  Scenario: With the login page on, an old login asks for the password again
    Given the mock is running with LOGIN_PAGE
    And I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s2&max_age=300" without a bearer
    Then I receive a 302 response
    And the response Location header contains "u/login?state="

  Scenario: A namespace goes by its own clock
    Given the mock is running
    And I keep cookies
    And I PUT "/ns/t1/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /ns/t1/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n1&login_hint=auth0%7Calice" without a bearer
    Then I receive a 302 response
    When I POST "/ns/t1/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /ns/t1/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=id_token&nonce=n2&login_hint=auth0%7Calice&max_age=300" without a bearer
    Then I receive a 302 response
    And the redirect fragment id_token claim "sub" equals "auth0|alice"
    And the redirect fragment id_token claim "auth_time" equals "1893456600"

  Scenario: A step-up with an old login asks for the password, then MFA
    Given the mock is running with LOGIN_PAGE
    And I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"10m"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s2&max_age=300&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor" without a bearer
    Then I receive a 302 response
    And the response Location header contains "u/login?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="

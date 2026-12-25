Feature: Login sessions and refresh tokens that expire
  SESSION_TTL and REFRESH_TOKEN_TTL end them on the mock's clock, so a test can
  check that a user who was away has to log in again.

  Background:
    Given the mock is running with SESSION_TTL "72h" and REFRESH_TOKEN_TTL "720h"

  Scenario: A silent login fails once the session has expired
    Given I keep cookies
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&login_hint=auth0%7Calice" without a bearer
    Then I receive a 302 response
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"71h"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none" without a bearer
    Then the response Location header contains "https://app/cb?code="
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"1h"}
      """
    And I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none" without a bearer
    Then the response Location header contains "error=login_required"

  Scenario: A refresh fails once the refresh token has expired
    Given I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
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
    And I POST "/admin0/clock/advance" with body:
      """
      {"by":"719h"}
      """
    And I refresh with the saved refresh_token and form body:
      """
      client_id=demo
      """
    Then I receive a 200 response
    When I save the refresh_token from the response
    And I POST "/admin0/clock/advance" with body:
      """
      {"by":"1h"}
      """
    And I refresh with the saved refresh_token and form body:
      """
      client_id=demo
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Unknown or invalid refresh token."

  Scenario: A namespace has the same limits on its own clock
    Given I keep cookies
    When I send "GET /ns/t1/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    Then I receive a 302 response
    When I PUT "/admin0/clock" with body:
      """
      {"offset":"73h"}
      """
    And I send "GET /ns/t1/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none" without a bearer
    Then the response Location header contains "https://app/cb?code="
    When I PUT "/ns/t1/admin0/clock" with body:
      """
      {"offset":"73h"}
      """
    And I send "GET /ns/t1/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none" without a bearer
    Then the response Location header contains "error=login_required"

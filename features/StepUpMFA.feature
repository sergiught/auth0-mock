Feature: Step-up MFA
  An app sends /authorize with the multi-factor acr_values to make the user pass
  MFA. The ID token then says so in amr and acr.

  Scenario: A logged-in user only passes MFA
    Given the mock is running with LOGIN_PAGE
    And I keep cookies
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
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s2&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor" without a bearer
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And I save the code from the redirect as "code"
    When I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=abc
      code={{code}}
      redirect_uri=https://app/cb
      """
    Then I receive a 200 response
    And the id_token claim "sub" equals "jane@example.com"
    And the id_token claim "amr" array contains "mfa"
    And the id_token claim "acr" equals "http://schemas.openid.net/pape/policies/2007/06/multi-factor"

  Scenario: A logout while the step-up page is open asks for the password again
    Given the mock is running with LOGIN_PAGE
    And I keep cookies
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor" without a bearer
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    When I send "GET /v2/logout?returnTo=https%3A%2F%2Fapp%2Fbye" without a bearer
    Then I receive a 302 response
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "login?state="

  Scenario: A silent request that asks for MFA is login_required
    Given the mock is running
    And I keep cookies
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    Then I receive a 302 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor" without a bearer
    Then I receive a 302 response
    And the response Location header contains "error=login_required"
    And the response Location header contains "error_description=Multifactor+authentication+required"

  Scenario: With the page off the step-up is approved at once
    Given the mock is running
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor" without a bearer
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And I save the code from the redirect as "code"
    When I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=abc
      code={{code}}
      redirect_uri=https://app/cb
      """
    Then I receive a 200 response
    And the id_token claim "amr" array contains "mfa"

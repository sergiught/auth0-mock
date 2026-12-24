Feature: Password reset
  With LOGIN_PAGE on, "Forgot password?" on the login page leads to a reset
  link, shown on the page instead of emailed. With the Management store on,
  the link changes the stored user's password.

  Scenario: A stored user resets the password from the login page
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I get "/u/login?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "reset-password/request?state="
    And the response body contains "Forgot password?"
    When I get "/u/reset-password/request?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "username"
    When I post to "/u/reset-password/request?state={{tx}}" with form body using saved values:
      """
      username=alice@example.com
      action=default
      """
    Then I receive a 200 response
    And the response body contains "Check Your Email"
    And I save the reset ticket from the page as "ticket"
    When I get "/u/reset-verify?ticket={{ticket}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "password-reset"
    And the response body has a form field named "re-enter-password"
    When I post to "/u/reset-verify?ticket={{ticket}}" with form body using saved values:
      """
      password-reset=N3w-secret!
      re-enter-password=N3w-secret!
      action=default
      """
    Then I receive a 200 response
    And the response body contains "Password Changed!"
    And the response body contains "login?state="
    When I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=alice@example.com
      password=Sup3r-secret!
      action=default
      """
    Then I receive a 200 response
    And the response body contains "Wrong email or password."
    When I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=alice@example.com
      password=N3w-secret!
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=abc
      username=alice@example.com
      password=Sup3r-secret!
      """
    Then I receive a 403 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=abc
      username=alice@example.com
      password=N3w-secret!
      """
    Then I receive a 200 response

  Scenario: A reset link works once
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/reset-password/request?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      action=default
      """
    Then I receive a 200 response
    And I save the reset ticket from the page as "ticket"
    When I post to "/u/reset-verify?ticket={{ticket}}" with form body using saved values:
      """
      password-reset=N3w-secret!
      re-enter-password=N3w-secret!
      action=default
      """
    Then I receive a 200 response
    When I get "/u/reset-verify?ticket={{ticket}}" using saved values
    Then I receive a 400 response
    And the response body contains "Invalid Link"
    When I post to "/u/reset-verify?ticket={{ticket}}" with form body using saved values:
      """
      password-reset=N3w-secret!
      re-enter-password=N3w-secret!
      action=default
      """
    Then I receive a 400 response
    And the response body contains "Invalid Link"

  Scenario: A reset link expires
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/clock" with body:
      """
      {"now":"2030-01-01T00:00:00Z"}
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/reset-password/request?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      action=default
      """
    Then I receive a 200 response
    And I save the reset ticket from the page as "ticket"
    When I POST "/admin0/clock/advance" with body:
      """
      {"by":"144h"}
      """
    Then I receive a 204 response
    When I get "/u/reset-verify?ticket={{ticket}}" using saved values
    Then I receive a 400 response
    And the response body contains "Link Expired"

  Scenario: A reset link from the Management API
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        users: []
      """
    And I have a valid bearer token
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"user_id":"auth0|bob","email":"bob@example.com","connection":"Username-Password-Authentication","password":"Sup3r-secret!"}
      """
    Then I receive a 201 response
    When I send "POST /api/v2/tickets/password-change" with body and a valid bearer:
      """
      {"user_id":"auth0|bob"}
      """
    Then I receive a 201 response
    And I save the reset ticket from the response as "ticket"
    When I get "/u/reset-verify?ticket={{ticket}}" using saved values
    Then I receive a 200 response
    And the response body contains "Change Your Password"
    When I post to "/u/reset-verify?ticket={{ticket}}" with form body using saved values:
      """
      password-reset=N3w-secret!
      re-enter-password=N3w-secret!
      action=default
      """
    Then I receive a 200 response
    And the response body contains "Password Changed!"
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=abc
      username=bob@example.com
      password=N3w-secret!
      """
    Then I receive a 200 response

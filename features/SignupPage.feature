Feature: Sign-up page
  With LOGIN_PAGE on, screen_hint=signup shows a sign-up form instead of the
  login form. Signing up logs in, and creates the user with the Management
  store on.

  Scenario: screen_hint=signup redirects to the sign-up page
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    Then I receive a 302 response
    And the response Location header contains "u/signup?state="
    And I save the login state from the redirect as "tx"
    When I get "/u/signup?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "email"
    And the response body has a form field named "password"
    And the response body has a form field named "action"

  Scenario: Signing up signs in as the email
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1&screen_hint=signup" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/signup?state={{tx}}" with form body using saved values:
      """
      email=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb"
    And the response Location header contains "state=s1"
    And I save the code from the redirect as "code"
    When I post to "/oauth/token" with form body using saved values:
      """
      grant_type=authorization_code
      client_id=abc
      code={{code}}
      redirect_uri=https://app/cb
      """
    Then I receive a 200 response
    And the access_token claim "sub" equals "jane@example.com"

  Scenario: An address that is not valid shows an error and the login stays usable
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/signup?state={{tx}}" with form body using saved values:
      """
      email=jane
      password=anything
      action=default
      """
    Then I receive a 400 response
    And the response body contains "Email is not valid."
    When I post to "/u/signup?state={{tx}}" with form body using saved values:
      """
      email=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="

  Scenario: With the store on, signing up creates a user with that password
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
      """
    And I have a valid bearer token
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/signup?state={{tx}}" with form body using saved values:
      """
      email=jane@example.com
      password=N3w-secret!
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I send "GET /api/v2/users" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "2"
    And the response JSON path "1.email" equals "jane@example.com"
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=abc
      username=jane@example.com
      password=N3w-secret!
      """
    Then I receive a 200 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=abc
      username=jane@example.com
      password=wrong
      """
    Then I receive a 403 response

  Scenario: With the store on, a taken email shows an error
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/signup?state={{tx}}" with form body using saved values:
      """
      email=alice@example.com
      password=N3w-secret!
      action=default
      """
    Then I receive a 400 response
    And the response body contains "The user already exists."

  Scenario: With the page off, screen_hint=signup goes straight to the redirect_uri
    Given the mock is running
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="

  Scenario: With a session, only prompt=login shows the sign-up page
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
    And the response header "Set-Cookie" contains "auth0="
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup&prompt=login" without a bearer
    Then I receive a 302 response
    And the response Location header contains "u/signup?state="
    And I save the login state from the redirect as "tx"
    When I get "/u/signup?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "<h1>Sign up</h1>"
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&screen_hint=signup" without a bearer
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="

Feature: Social login
  With LOGIN_PAGE on, /authorize with a social or enterprise connection shows a
  page that stands in for the provider. Any email logs in.

  Scenario: Logging in through google-oauth2
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1&connection=google-oauth2" without a bearer
    Then I receive a 302 response
    And the response Location header contains "u/social?state="
    And the response Location header contains "connection=google-oauth2"
    And I save the login state from the redirect as "tx"
    When I get "/u/social?state={{tx}}&connection=google-oauth2" using saved values
    Then I receive a 200 response
    And the response body contains "Continue with google-oauth2"
    And the response body has a form field named "email"
    And the response body has a form field named "action"
    When I post to "/u/social?state={{tx}}&connection=google-oauth2" with form body using saved values:
      """
      email=jane@example.com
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
    And the access_token claim "sub" equals "google-oauth2|802774206543230122595"
    And the id_token claim "sub" equals "google-oauth2|802774206543230122595"
    And the id_token claim "email" equals "jane@example.com"

  Scenario: Cancelling answers the app with access_denied
    Given the mock is running with LOGIN_PAGE
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1&connection=google-oauth2" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/social?state={{tx}}&connection=google-oauth2" with form body using saved values:
      """
      action=cancel
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?"
    And the response Location header contains "error=access_denied"
    And the response Location header contains "error_description=User+did+not+authorize+the+request"
    And the response Location header contains "state=s1"

  Scenario: prompt=none does not reuse a password session for a connection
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
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none" without a bearer
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none&connection=google-oauth2" without a bearer
    Then I receive a 302 response
    And the response Location header contains "error=login_required"

  Scenario: With the store on, a stored connection has a button and its user is stored
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        connections:
          - id: con_db
            name: Username-Password-Authentication
            strategy: auth0
          - id: con_google
            name: google-oauth2
            strategy: google-oauth2
      """
    And I have a valid bearer token
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code" without a bearer
    And I save the login state from the redirect as "tx"
    And I get "/u/login?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "Continue with google-oauth2"
    And the response body does not contain "Continue with Username-Password-Authentication"
    When I get "/u/social?state={{tx}}&connection=google-oauth2" using saved values
    Then I receive a 200 response
    When I post to "/u/social?state={{tx}}&connection=google-oauth2" with form body using saved values:
      """
      email=jane@example.com
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    When I send "GET /api/v2/users" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "1"
    And the response JSON path "0.user_id" equals "google-oauth2|802774206543230122595"
    And the response JSON path "0.email" equals "jane@example.com"
    And the response JSON path "0.identities.0.isSocial" equals "true"

  Scenario: With the page off, connection is ignored
    Given the mock is running
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&connection=google-oauth2" without a bearer
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="

Feature: Logins with stored users
  With MGMT_STORE on, a login that names a stored user checks the stored
  password and block flag, and the token carries the stored user's id and
  permissions.

  Scenario: A password login gives the stored sub and permissions
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
        roles:
          - id: rol_1
            name: editor
      """
    And I have a valid bearer token
    When I send "POST /api/v2/roles/rol_1/permissions" with body and a valid bearer:
      """
      {"permissions":[{"resource_server_identifier":"http://example/api/v2/","permission_name":"read:x"}]}
      """
    Then I receive a 201 response
    When I send "POST /api/v2/users/auth0|alice/roles" with body and a valid bearer:
      """
      {"roles":["rol_1"]}
      """
    Then I receive a 204 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=Sup3r-secret!
      audience=http://example/api/v2/
      """
    Then I receive a 200 response
    And the access_token claim "sub" equals "auth0|alice"
    And the access_token claim "permissions" array contains "read:x"

  Scenario: A wrong password is refused
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
      """
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=wrong
      """
    Then I receive a 403 response
    And the response JSON path "error" equals "invalid_grant"
    And the response JSON path "error_description" equals "Wrong email or password."

  Scenario: A blocked user is refused
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
            blocked: true
      """
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=Sup3r-secret!
      """
    Then I receive a 401 response
    And the response JSON path "error_description" equals "user is blocked"

  Scenario: A signed-up user can log in
    Given the mock restarts with the Management store on
    When I post to "/dbconnections/signup" with body:
      """
      {"client_id":"demo","email":"bob@example.com","password":"Sup3r-secret!","connection":"Username-Password-Authentication"}
      """
    Then I receive a 200 response
    And the response JSON path "email" equals "bob@example.com"
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=bob@example.com
      password=Sup3r-secret!
      """
    Then I receive a 200 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=bob@example.com
      password=wrong
      """
    Then I receive a 403 response

  Scenario: A stored user who is not a member of the organization is refused
    Given the mock restarts with the Management store and LOGIN_PAGE on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
        organizations:
          - id: org_abc
            name: acme
      """
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1&organization=acme" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=alice@example.com
      password=Sup3r-secret!
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "error=access_denied"
    And the response Location header contains "state=s1"

  Scenario: A deleted stored user is refused until a user with that name is stored again
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
            connection: Username-Password-Authentication
            password: "Sup3r-secret!"
      """
    And I have a valid bearer token
    When I send "DELETE /api/v2/users/auth0|alice" with a valid bearer
    Then I receive a 204 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=Sup3r-secret!
      """
    Then I receive a 403 response
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"connection":"Username-Password-Authentication","email":"alice@example.com","password":"N3w-secret!"}
      """
    Then I receive a 201 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=password
      client_id=demo
      username=alice@example.com
      password=N3w-secret!
      """
    Then I receive a 200 response

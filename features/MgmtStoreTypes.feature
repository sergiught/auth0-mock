Feature: Stored Management API main types
  With the Management store on, users and roles keep their data, apply the
  defaults and report errors the way Auth0 does.

  Background:
    Given the mock restarts with the Management store on
    And I have a valid bearer token

  Scenario: A created user gets an id and the defaults
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"ann@example.com","connection":"Username-Password-Authentication","password":"Passw0rd!x"}
      """
    Then I receive a 201 response
    And the response JSON path "user_id" matches the regexp "^auth0\|[0-9a-f]{24}$"
    And the response JSON path "email_verified" equals "false"
    And the response JSON path "blocked" equals "false"
    And the response JSON path "logins_count" equals "0"

  Scenario: A duplicate email is a conflict
    Given I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"dup@example.com","connection":"Username-Password-Authentication","password":"Passw0rd!x"}
      """
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"dup@example.com","connection":"Username-Password-Authentication","password":"Passw0rd!x"}
      """
    Then I receive a 409 response
    And the response JSON path "message" equals "The user already exists."

  Scenario: Assigning an unknown role is a 404
    Given I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"user_id":"auth0|norole","email":"n@example.com","connection":"Username-Password-Authentication"}
      """
    When I send "POST /api/v2/users/auth0|norole/roles" with body and a valid bearer:
      """
      {"roles":["rol_missing"]}
      """
    Then I receive a 404 response
    And the response JSON path "message" equals "The role does not exist."

  Scenario: The password never leaves the store
    When I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"email":"secret@example.com","connection":"Username-Password-Authentication","password":"Sup3rSecret!pw"}
      """
    Then I receive a 201 response
    And the response JSON path "password" does not exist
    When I send "GET /api/v2/users" with a valid bearer
    Then the response body does not contain "Sup3rSecret"
    When I GET "/admin0/journal"
    Then I receive a 200 response
    And the response body contains "secret@example.com"
    And the response body does not contain "Sup3rSecret"

  Scenario: A metadata PATCH merges
    Given I send "POST /api/v2/users" with body and a valid bearer:
      """
      {"user_id":"auth0|meta","email":"m@example.com","connection":"Username-Password-Authentication","user_metadata":{"a":1,"b":2}}
      """
    When I send "PATCH /api/v2/users/auth0|meta" with body and a valid bearer:
      """
      {"user_metadata":{"b":3,"c":4}}
      """
    Then I receive a 200 response
    And the response JSON path "user_metadata.a" equals "1"
    And the response JSON path "user_metadata.b" equals "3"
    And the response JSON path "user_metadata.c" equals "4"

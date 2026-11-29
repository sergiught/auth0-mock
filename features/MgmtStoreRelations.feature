Feature: Stored Management API relations
  With the Management store on, role, organization and permission links are
  kept and read back from both sides.

  Scenario: Assigning a role shows up on both sides
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
        roles:
          - id: rol_1
            name: editor
      """
    And I have a valid bearer token
    When I send "POST /api/v2/users/auth0|alice/roles" with body and a valid bearer:
      """
      {"roles":["rol_1"]}
      """
    Then I receive a 204 response
    When I send "GET /api/v2/users/auth0|alice/roles" with a valid bearer
    Then the response JSON path "0.name" equals "editor"
    When I send "GET /api/v2/roles/rol_1/users" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.user_id" equals "auth0|alice"

  Scenario: Role permissions appear on the user with their source
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
        roles:
          - id: rol_1
            name: editor
      """
    And I have a valid bearer token
    When I send "POST /api/v2/roles/rol_1/permissions" with body and a valid bearer:
      """
      {"permissions":[{"resource_server_identifier":"https://api","permission_name":"read:x"}]}
      """
    Then I receive a 201 response
    When I send "POST /api/v2/users/auth0|alice/roles" with body and a valid bearer:
      """
      {"roles":["rol_1"]}
      """
    Then I receive a 204 response
    When I send "GET /api/v2/users/auth0|alice/permissions" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.permission_name" equals "read:x"
    And the response JSON path "0.sources.0.source_id" equals "rol_1"
    And the response JSON path "0.sources.0.source_name" equals "editor"
    And the response JSON path "0.sources.0.source_type" equals "ROLE"

  Scenario: An organization member can hold a role in that organization
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
        roles:
          - id: rol_1
            name: editor
        organizations:
          - id: org_1
            name: acme
      """
    And I have a valid bearer token
    When I send "POST /api/v2/organizations/org_1/members" with body and a valid bearer:
      """
      {"members":["auth0|alice"]}
      """
    Then I receive a 204 response
    When I send "POST /api/v2/organizations/org_1/members/auth0|alice/roles" with body and a valid bearer:
      """
      {"roles":["rol_1"]}
      """
    Then I receive a 204 response
    When I send "GET /api/v2/organizations/org_1/members/auth0|alice/roles" with a valid bearer
    Then the response JSON path "0.name" equals "editor"
    When I send "GET /api/v2/users/auth0|alice/organizations" with a valid bearer
    Then the response JSON path "0.name" equals "acme"

  Scenario: An organization's enabled connection can be patched
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        organizations:
          - id: org_1
            name: acme
        connections:
          - id: con_1
            name: db
            strategy: auth0
      """
    And I have a valid bearer token
    When I send "POST /api/v2/organizations/org_1/enabled_connections" with body and a valid bearer:
      """
      {"connection_id":"con_1","assign_membership_on_login":true}
      """
    Then I receive a 201 response
    And the response JSON path "connection.name" equals "db"
    When I send "PATCH /api/v2/organizations/org_1/enabled_connections/con_1" with body and a valid bearer:
      """
      {"show_as_button":false}
      """
    Then I receive a 200 response
    And the response JSON path "show_as_button" equals "false"
    And the response JSON path "assign_membership_on_login" equals "true"

  Scenario: Deleting a role drops its links
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
        roles:
          - id: rol_1
            name: editor
        relations:
          users/auth0|alice/roles: [rol_1]
      """
    And I have a valid bearer token
    When I send "DELETE /api/v2/roles/rol_1" with a valid bearer
    Then I receive a 200 response
    When I send "GET /api/v2/users/auth0|alice/roles" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "0"

  Scenario: Seeded relations come back after a reset, and keep_seed=false empties them
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|alice"
            email: alice@example.com
        roles:
          - id: rol_1
            name: editor
        relations:
          users/auth0|alice/roles: [rol_1]
      """
    And I have a valid bearer token
    When I send "GET /api/v2/users/auth0|alice/roles" with a valid bearer
    Then the response JSON path "0.id" equals "rol_1"
    When I send "DELETE /api/v2/users/auth0|alice/roles" with body and a valid bearer:
      """
      {"roles":["rol_1"]}
      """
    And I send "GET /api/v2/users/auth0|alice/roles" with a valid bearer
    Then the response JSON path "#" equals "0"
    When I reset all mock state
    And I send "GET /api/v2/users/auth0|alice/roles" with a valid bearer
    Then the response JSON path "0.id" equals "rol_1"
    When I send "POST /admin0/reset?keep_seed=false" without a bearer
    Then I receive a 204 response
    When I send "GET /api/v2/users" with a valid bearer
    Then the response JSON path "#" equals "0"
    When I send "GET /api/v2/roles" with a valid bearer
    Then the response JSON path "#" equals "0"

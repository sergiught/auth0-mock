Feature: Stored Management API search
  With the Management store on, the users list takes the q search language,
  and lists take fields, sort and the lookup routes.

  Background:
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        users:
          - user_id: "auth0|ann"
            email: ann@acme.com
            logins_count: 3
          - user_id: "auth0|bob"
            email: bob@acme.com
            logins_count: 12
          - user_id: "auth0|cy"
            email: cy@other.org
            logins_count: 7
        organizations:
          - id: org_1
            name: acme-corp
      """
    And I have a valid bearer token

  Scenario: Searching users by email domain
    When I send "GET /api/v2/users?q=email:*%40acme.com&include_totals=true" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "total" equals "2"
    And the response JSON path "users.0.email" equals "ann@acme.com"
    And the response JSON path "users.1.email" equals "bob@acme.com"

  Scenario: A range on logins_count
    When I send "GET /api/v2/users?q=logins_count:%5B5%20TO%20*%5D" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "2"
    And the response JSON path "0.email" equals "bob@acme.com"
    And the response JSON path "1.email" equals "cy@other.org"

  Scenario: NOT excludes matches
    When I send "GET /api/v2/users?q=-email:*%40acme.com" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "1"
    And the response JSON path "0.email" equals "cy@other.org"

  Scenario: Sorting users by logins_count descending
    When I send "GET /api/v2/users?sort=logins_count:-1" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.email" equals "bob@acme.com"
    And the response JSON path "1.email" equals "cy@other.org"
    And the response JSON path "2.email" equals "ann@acme.com"

  Scenario: Fields keeps only the named keys
    When I send "GET /api/v2/users?fields=email&include_fields=true" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "0.email" equals "ann@acme.com"
    And the response JSON path "0.user_id" does not exist

  Scenario: Users by email
    When I send "GET /api/v2/users-by-email?email=bob@acme.com" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "1"
    And the response JSON path "0.user_id" equals "auth0|bob"

  Scenario: Users by email on a miss is an empty list
    When I send "GET /api/v2/users-by-email?email=nobody@acme.com" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "#" equals "0"

  Scenario: An organization by name ignores case
    When I send "GET /api/v2/organizations/name/ACME-Corp" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "id" equals "org_1"

  Scenario: An unknown organization name is a 404
    When I send "GET /api/v2/organizations/name/nope" with a valid bearer
    Then I receive a 404 response
    And the response JSON path "message" equals "No organization found by that id or name"

  Scenario: Unsupported search syntax is a 400
    When I send "GET /api/v2/users?q=email:ann~" with a valid bearer
    Then I receive a 400 response
    And the response JSON path "error" equals "Bad Request"
    And the response JSON path "errorCode" equals "invalid_query_string"
    And the response JSON path "message" equals "query syntax not supported by auth0-mock: fuzzy match (~)"

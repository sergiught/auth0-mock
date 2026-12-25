Feature: Custom claims in ID tokens and for one user
  Claims can be set for every ID token, or for one user's ID and access
  tokens. They also show in /userinfo.

  Background:
    Given the mock is running

  Scenario: A claim for every ID token shows in the ID token and /userinfo
    When I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"admin"}
      """
    Then I receive a 204 response
    When I POST "/oauth/token" with body:
      """
      {"grant_type":"password","client_id":"demo","username":"jane@example.com","password":"pw","audience":"https://api/"}
      """
    Then I receive a 200 response
    And the id_token claim "role" equals "admin"
    And the access_token claim "role" is absent
    When I save the access_token as my bearer
    And I send "GET /userinfo" with a valid bearer
    Then I receive a 200 response
    And the response JSON path "role" equals "admin"

  Scenario: One user's claims, set by email, win and add an access token claim
    When I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"everyone"}
      """
    And I PUT "/admin0/claims/users/jane@example.com" with body:
      """
      {"id_token":{"role":"jane"},"access_token":{"tier":"gold"}}
      """
    Then I receive a 204 response
    When I POST "/oauth/token" with body:
      """
      {"grant_type":"password","client_id":"demo","username":"Jane@Example.com","password":"pw","audience":"https://api/"}
      """
    Then I receive a 200 response
    And the id_token claim "role" equals "jane"
    And the access_token claim "tier" equals "gold"

  Scenario: An ID token with a wrong nonce after a code login
    When I PUT "/admin0/claims/id-token" with body:
      """
      {"nonce":"wrong"}
      """
    And I start /authorize with nonce "n-1"
    And I exchange the code without a verifier
    Then I receive a 200 response
    And the id_token claim "nonce" equals "wrong"

  Scenario: A refresh picks up a changed claim
    When I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"viewer"}
      """
    And I POST "/oauth/token" with body:
      """
      {"grant_type":"password","client_id":"demo","username":"jane@example.com","password":"pw","scope":"openid offline_access"}
      """
    Then the id_token claim "role" equals "viewer"
    When I save the refresh_token from the response
    And I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"admin"}
      """
    And I refresh with the saved refresh_token and form body:
      """
      client_id=demo
      """
    Then I receive a 200 response
    And the id_token claim "role" equals "admin"

  Scenario: Claims can be read and removed
    Given I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"admin"}
      """
    And I PUT "/admin0/claims/users/jane@example.com" with body:
      """
      {"id_token":{"role":"jane"}}
      """
    When I GET "/admin0/claims/id-token"
    Then the response JSON path "role" equals "admin"
    When I GET "/admin0/claims/users/jane@example.com"
    Then the response JSON path "id_token.role" equals "jane"
    When I GET "/admin0/claims/users"
    Then the response JSON path "#" equals "1"
    And the response JSON path "0.user" equals "jane@example.com"
    When I DELETE "/admin0/claims/id-token"
    Then I receive a 204 response
    When I GET "/admin0/claims/id-token"
    Then I receive a 200 response
    And the response JSON path "role" does not exist
    When I DELETE "/admin0/claims/users/jane@example.com"
    Then I receive a 204 response
    When I GET "/admin0/claims/users/jane@example.com"
    Then I receive a 404 response
    And the response body contains "unknown_user"

  Scenario: Reset clears ID token and user claims
    When I PUT "/admin0/claims/id-token" with body:
      """
      {"role":"admin"}
      """
    Then I receive a 204 response
    When I PUT "/admin0/claims/users/jane@example.com" with body:
      """
      {"id_token":{"role":"jane"}}
      """
    Then I receive a 204 response
    When I reset all mock state
    And I GET "/admin0/claims/id-token"
    Then I receive a 200 response
    And the response JSON path "role" does not exist
    When I GET "/admin0/claims/users"
    Then the response JSON path "#" equals "0"

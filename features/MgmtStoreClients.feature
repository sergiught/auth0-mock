Feature: Client secrets on the token endpoint
  With MGMT_STORE on, a stored client must present its client_secret at
  /oauth/token. Clients the store never held keep working with any secret.

  Background:
    Given the mock restarts with the Management store on and seed file:
      """
      management:
        clients:
          - client_id: c1
            name: Secret app
            client_secret: "0123456789abcdef0123456789abcdef0123456789abcdef"
          - client_id: spa
            name: Public app
            token_endpoint_auth_method: none
      """

  Scenario: The right secret gets a token
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=c1
      client_secret=0123456789abcdef0123456789abcdef0123456789abcdef
      """
    Then I receive a 200 response

  Scenario: A wrong secret is refused
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=c1
      client_secret=nope
      """
    Then I receive a 401 response
    And the response JSON path "error" equals "access_denied"
    And the response JSON path "error_description" equals "Unauthorized"

  Scenario: HTTP Basic credentials work
    When I post to "/oauth/token" with form body and Basic credentials "c1:0123456789abcdef0123456789abcdef0123456789abcdef":
      """
      grant_type=client_credentials
      """
    Then I receive a 200 response

  Scenario: A client with auth method none needs no secret
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=spa
      """
    Then I receive a 200 response

  Scenario: A deleted client is refused
    Given I have a valid bearer token
    When I send "DELETE /api/v2/clients/c1" with a valid bearer
    Then I receive a 204 response
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=c1
      client_secret=0123456789abcdef0123456789abcdef0123456789abcdef
      """
    Then I receive a 401 response

  Scenario: Rotating a secret replaces the old one
    Given I have a valid bearer token
    When I send "POST /api/v2/clients/c1/rotate-secret" with a valid bearer
    Then I receive a 200 response
    And I save the response JSON path "client_secret" as "newsecret"
    When I post to "/oauth/token" with form body:
      """
      grant_type=client_credentials
      client_id=c1
      client_secret=0123456789abcdef0123456789abcdef0123456789abcdef
      """
    Then I receive a 401 response
    When I post to "/oauth/token" with form body using saved values:
      """
      grant_type=client_credentials
      client_id=c1
      client_secret={{newsecret}}
      """
    Then I receive a 200 response
    When I send "POST /api/v2/clients/nope/rotate-secret" with a valid bearer
    Then I receive a 404 response
    And the response JSON path "errorCode" equals "inexistent_client"

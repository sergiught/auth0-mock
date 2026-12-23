Feature: MFA on the login page
  With LOGIN_PAGE and MFA on, the login page and /activate ask for a second
  factor after the password. The mock accepts fixed codes and asks no device.

  Scenario: A code finishes the login
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-otp-challenge?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "code"
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: A wrong code shows an error and the login stays usable
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=000000
      action=default
      """
    Then I receive a 400 response
    And the response body contains "The code you entered is invalid"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: Picking SMS through Try another method
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-otp-challenge?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "Try another method"
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      action=pick-authenticator
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-login-options?state="
    And I save the login state from the redirect as "tx"
    When I get "/u/mfa-login-options?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "SMS"
    When I post to "/u/mfa-login-options?state={{tx}}" with form body using saved values:
      """
      action=sms
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-sms-challenge?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-sms-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: Approving a push
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      action=pick-authenticator
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-login-options?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-login-options?state={{tx}}" with form body using saved values:
      """
      action=push-notification
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-push-challenge-push?state="
    And I save the login state from the redirect as "tx"
    When I get "/u/mfa-push-challenge-push?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "Manually Enter Code"
    When I post to "/u/mfa-push-challenge-push?state={{tx}}" with form body using saved values:
      """
      action=continue
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: A recovery code shows the new code before the login finishes
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      action=pick-authenticator
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-login-options?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-login-options?state={{tx}}" with form body using saved values:
      """
      action=recovery-code
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-recovery-code-challenge?state="
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-recovery-code-challenge?state={{tx}}" with form body using saved values:
      """
      code=ABCDEFGHIJKLMNOP
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-recovery-code-challenge-new-code?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-recovery-code-challenge-new-code?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "ABCDEFGHIJKLMNOP"
    When I post to "/u/mfa-recovery-code-challenge-new-code?state={{tx}}" with form body using saved values:
      """
      saved=on
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: A user with one SMS method starts on the SMS page
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa/users/jane@example.com" with body:
      """
      {"required":true,"authenticators":[{"type":"oob","oob_channel":"sms","name":"XXX-XXX-0100"}]}
      """
    And I receive a 200 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-sms-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-sms-challenge?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "XXX-XXX-0100"
    And the response body does not contain "Try another method"
    When I post to "/u/mfa-sms-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: A user with settings but no method sets up an authenticator app
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa/users/jane@example.com" with body:
      """
      {"required":true,"authenticators":[]}
      """
    And I receive a 200 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-begin-enroll-options?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-begin-enroll-options?state={{tx}}" with form body using saved values:
      """
      action=otp
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-otp-enrollment-qr?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-otp-enrollment-qr?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "code"
    When I post to "/u/mfa-otp-enrollment-qr?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-recovery-code-enrollment?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-recovery-code-enrollment?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "ABCDEFGHIJKLMNOP"
    When I post to "/u/mfa-recovery-code-enrollment?state={{tx}}" with form body using saved values:
      """
      saved=on
      action=continue
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: Setting up SMS, which the next login asks for
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa/users/jane@example.com" with body:
      """
      {"required":true,"authenticators":[]}
      """
    And I receive a 200 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-begin-enroll-options?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-begin-enroll-options?state={{tx}}" with form body using saved values:
      """
      action=sms
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-sms-enrollment?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-sms-enrollment?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body has a form field named "phone"
    When I post to "/u/mfa-sms-enrollment?state={{tx}}" with form body using saved values:
      """
      phone=+1 (555) 010-0123
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-sms-enrollment-verify?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-sms-enrollment-verify?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "15550100123"
    When I post to "/u/mfa-sms-enrollment-verify?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-recovery-code-enrollment?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-recovery-code-enrollment?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "ABCDEFGHIJKLMNOP"
    When I post to "/u/mfa-recovery-code-enrollment?state={{tx}}" with form body using saved values:
      """
      saved=on
      action=continue
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-sms-challenge?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-sms-challenge?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "15550100123"
    When I post to "/u/mfa-sms-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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

  Scenario: Setting up push
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa/users/jane@example.com" with body:
      """
      {"required":true,"authenticators":[]}
      """
    And I receive a 200 response
    When I send "GET /authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s1" without a bearer
    And I save the login state from the redirect as "tx"
    And I post to "/u/login?state={{tx}}" with form body using saved values:
      """
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-begin-enroll-options?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I post to "/u/mfa-begin-enroll-options?state={{tx}}" with form body using saved values:
      """
      action=push-notification
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-push-enrollment-qr?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-push-enrollment-qr?state={{tx}}" using saved values
    Then I receive a 200 response
    When I post to "/u/mfa-push-enrollment-qr?state={{tx}}" with form body using saved values:
      """
      action=continue
      """
    Then I receive a 302 response
    And the response Location header contains "mfa-recovery-code-enrollment?state="
    And I save the login state from the redirect as "tx"
    And the response header "Set-Cookie" does not exist
    When I get "/u/mfa-recovery-code-enrollment?state={{tx}}" using saved values
    Then I receive a 200 response
    And the response body contains "ABCDEFGHIJKLMNOP"
    When I post to "/u/mfa-recovery-code-enrollment?state={{tx}}" with form body using saved values:
      """
      saved=on
      action=continue
      """
    Then I receive a 302 response
    And the response Location header contains "https://app/cb?code="
    And the response header "Set-Cookie" contains "="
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
    When I send "GET /admin0/mfa/users/jane@example.com" without a bearer
    Then I receive a 200 response
    And the response body contains "push"
    And the response body contains "otp"

  Scenario: A device login asks for MFA before the confirmation
    Given the mock is running with LOGIN_PAGE
    And I PUT "/admin0/mfa-required" with body:
      """
      {"required":true}
      """
    And I receive a 204 response
    When I post to "/oauth/device/code" with form body:
      """
      client_id=tv
      """
    And I save the response JSON path "device_code" as "dc"
    And I save the response JSON path "user_code" as "uc"
    And I post to "/activate" with form body using saved values:
      """
      code={{uc}}
      action=default
      """
    And I save the form field "state" from the page as "step"
    And I post to "/activate" with form body using saved values:
      """
      state={{step}}
      username=jane@example.com
      password=anything
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "u/mfa-otp-challenge?state="
    And the response header "Set-Cookie" does not exist
    And I save the login state from the redirect as "tx"
    When I post to "/u/mfa-otp-challenge?state={{tx}}" with form body using saved values:
      """
      code=123456
      action=default
      """
    Then I receive a 302 response
    And the response Location header contains "../activate?state="
    And I save the login state from the redirect as "back"
    When I get "/activate?state={{back}}" using saved values
    Then I receive a 200 response
    And the response body contains "Device Confirmation"
    And I save the form field "state" from the page as "confirm"
    When I post to "/activate" with form body using saved values:
      """
      state={{confirm}}
      action=confirm
      """
    Then I receive a 200 response
    When I post to "/oauth/token" with form body using saved values:
      """
      grant_type=urn:ietf:params:oauth:grant-type:device_code
      client_id=tv
      device_code={{dc}}
      """
    Then I receive a 200 response
    And the access_token claim "sub" equals "jane@example.com"

  Scenario: With MFA off the password goes straight to the app
    Given the mock is running with LOGIN_PAGE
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
    And the response header "Set-Cookie" contains "="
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

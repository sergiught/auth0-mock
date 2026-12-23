package authapi

import "github.com/sergiught/auth0-mock/internal/mfa"

// The first-time setup pages of the login page, named as Auth0 names them
// under /u/.
const (
	pageSetup            = "mfa-begin-enroll-options"
	pageSetupOTP         = "mfa-otp-enrollment-qr"
	pageSetupSMS         = "mfa-sms-enrollment"
	pageSetupSMSVerify   = "mfa-sms-enrollment-verify"
	pageSetupVoice       = "mfa-voice-enrollment"
	pageSetupVoiceVerify = "mfa-voice-enrollment-verify"
	pageSetupPush        = "mfa-push-enrollment-qr"
	pageSetupRecovery    = "mfa-recovery-code-enrollment"
)

// The texts of the setup pages, in Auth0's words except the push page and the
// hints.
const (
	titleSetup       = "Keep Your Account Safe"
	titleSetupMethod = "Secure Your Account"

	textSetup      = "Add another authentication method."
	textSetupOTP   = "Manually enter the following code into your preferred authenticator app and then enter the provided one-time code below."
	textSetupSMS   = "Enter your phone number below. An SMS will be sent to that number with a code to enter on the next screen."
	textSetupVoice = "Enter your phone number below. A voice call will be placed on that number with a code to enter on the next screen."
	textSetupPush  = "No app is needed here: Continue stands for scanning the code with the Auth0 Guardian app."

	labelPhone = "Phone number"

	errPhoneEmpty  = "Please enter a phone number"
	errPhoneDigits = "Phone number can only include digits."
	errPhoneWrong  = "Seems that your phone number is not valid. Please check and retry."

	hintPhone     = "This is a mock: nothing is sent, so any number of 6 to 15 digits works."
	hintSetupPush = "This is a mock: the login goes on without a device."
)

// mfaSetup is how one kind of second factor is set up on the login page.
type mfaSetup struct {
	action string // Its button value on the first setup page, as on the picker.
	page   string // The first page of its setup.
	text   string // The text of that page.
	hint   string // The grey line under that page's form.
	verify string // The page that takes the code sent to a typed phone number, or empty.
}

// mfaSetups is every kind that can be set up. Auth0 has no setup page for
// email.
var mfaSetups = []mfaSetup{
	{action: "otp", page: pageSetupOTP, text: textSetupOTP, hint: hintCode},
	{action: "sms", page: pageSetupSMS, text: textSetupSMS, hint: hintPhone, verify: pageSetupSMSVerify},
	{action: "voice", page: pageSetupVoice, text: textSetupVoice, hint: hintPhone, verify: pageSetupVoiceVerify},
	{action: "push-notification", page: pageSetupPush, text: textSetupPush, hint: hintSetupPush},
}

// setupAuthenticators is what setting up a kind adds to the user, the same as
// /mfa/associate adds. A push device comes with its one-time codes.
func setupAuthenticators(action, phone string) []mfa.AuthenticatorConfig {
	switch action {
	case "sms":
		return []mfa.AuthenticatorConfig{{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelSMS, Name: phone}}
	case "voice":
		return []mfa.AuthenticatorConfig{{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelVoice, Name: phone}}
	case "push-notification":
		return []mfa.AuthenticatorConfig{{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelPush}, {Type: mfa.TypeOTP}}
	default:
		return []mfa.AuthenticatorConfig{{Type: mfa.TypeOTP}}
	}
}

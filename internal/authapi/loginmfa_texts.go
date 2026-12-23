package authapi

import "github.com/sergiught/auth0-mock/internal/mfa"

// The MFA pages of the login page, named as Auth0 names them under /u/.
const (
	pageOTP      = "mfa-otp-challenge"
	pageSMS      = "mfa-sms-challenge"
	pageVoice    = "mfa-voice-challenge"
	pageEmail    = "mfa-email-challenge"
	pagePush     = "mfa-push-challenge-push"
	pageRecovery = "mfa-recovery-code-challenge"
	pageNewCode  = "mfa-recovery-code-challenge-new-code"
	pagePicker   = "mfa-login-options"
)

// The values of the buttons on the MFA pages, all named "action".
const (
	actionDefault    = "default"
	actionPick       = "pick-authenticator"
	actionResendCode = "resend-code"
	actionResendPush = "resend"
	actionContinue   = "continue"
	actionEnterOTP   = "enter-otp-code"
	actionBack       = "back-action"
)

// The texts of the MFA pages, in Auth0's words except the hints.
const (
	titleChallenge = "Verify Your Identity"
	titlePicker    = "Other Methods"
	titleSaveCode  = "Almost There!"

	textSaveCode  = "Copy this recovery code and keep it somewhere safe. You'll need it if you ever need to log in without your device."
	labelSaveCode = "I have safely recorded this code"

	buttonContinue  = "Continue"
	buttonPick      = "Try another method"
	buttonResponded = "I've responded on my device"
	buttonEnterOTP  = "Manually Enter Code"
	buttonBack      = "Go back"

	errCodeEmpty   = "Please enter a code"
	errCodeFormat  = "OTP Code must have 6 numeric characters"
	errCodeWrong   = "The code you entered is invalid"
	errCodeUnsaved = "Please confirm you have recorded the code"

	// Shown on the login form to a user whose MFA settings have no active method.
	errNoMFAMethod = "This user has no active MFA method."

	hintCode     = "This is a mock: the code is " + mfa.AcceptedOTP + "."
	hintRecovery = "This is a mock: the recovery code is " + mfa.AcceptedRecoveryCode + "."
	hintPush     = "This is a mock: no device is asked. The first button approves the login."
	hintNewCode  = "This is a mock: the recovery code never changes."
)

// mfaKind is one kind of second factor, as the login page shows it.
type mfaKind struct {
	typ, channel string // The mfa.AuthenticatorConfig it stands for.
	action       string // Its button value on the picker.
	button       string // Its button label on the picker.
	page         string // Its challenge page.
	text         string // The text of that page. A %s takes the authenticator's name.
	noName       string // What stands in for a missing name.
	label        string // The label of the code field; empty when there is no field.
	resend       string // The label of the resend button; empty when there is none.
	hint         string // The grey line under the form.
}

// mfaKinds is every kind there is, in the order a user without MFA settings
// is offered them.
var mfaKinds = []mfaKind{
	{
		typ: mfa.TypeOTP, action: "otp", button: "Google Authenticator or similar", page: pageOTP,
		text:  "Check your preferred one-time password application for a code.",
		label: "Enter your one-time code", hint: hintCode,
	},
	{
		typ: mfa.TypeOOB, channel: mfa.ChannelSMS, action: "sms", button: "SMS", page: pageSMS,
		text: "We've sent a text message to: %s", noName: "your phone",
		label: "Enter the 6-digit code", resend: "Resend", hint: hintCode,
	},
	{
		typ: mfa.TypeOOB, channel: mfa.ChannelVoice, action: "voice", button: "Phone", page: pageVoice,
		text: "We've sent a 6-digit code via voice phone call to the following phone number: %s", noName: "your phone",
		label: "Enter the 6-digit code", resend: "Call again", hint: hintCode,
	},
	{
		typ: mfa.TypeOOB, channel: mfa.ChannelEmail, action: "email", button: "Email", page: pageEmail,
		text: "We've sent an email with your code to %s", noName: "your email",
		label: "Enter the code", resend: "Resend", hint: hintCode,
	},
	{
		typ: mfa.TypeOOB, channel: mfa.ChannelPush, action: "push-notification", button: "Notification via Auth0 Guardian app", page: pagePush,
		text: "We've sent a notification to the following device via the Auth0 Guardian app: %s", noName: "your device",
		resend: "Resend", hint: hintPush,
	},
	{
		typ: mfa.TypeRecoveryCode, action: "recovery-code", button: "Recovery code", page: pageRecovery,
		text:  "Enter the recovery code you were provided during your initial enrollment.",
		label: "Enter your recovery code", hint: hintRecovery,
	},
}

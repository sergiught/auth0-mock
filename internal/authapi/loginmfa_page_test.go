package authapi

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

func TestMFAMethods(t *testing.T) {
	off := false
	sms := func(name string, active *bool) mfa.AuthenticatorConfig {
		return mfa.AuthenticatorConfig{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelSMS, Name: name, Active: active}
	}
	otp := mfa.AuthenticatorConfig{Type: mfa.TypeOTP}
	recovery := mfa.AuthenticatorConfig{Type: mfa.TypeRecoveryCode}

	tests := []struct {
		name       string
		auths      []mfa.AuthenticatorConfig
		configured bool
		pages      []string
		smsSuffix  string
	}{
		{
			name:      "not configured",
			pages:     []string{pageOTP, pageSMS, pageVoice, pageEmail, pagePush, pageRecovery},
			smsSuffix: "your phone",
		},
		{name: "empty list", configured: true},
		{
			name:       "only inactive",
			configured: true,
			auths:      []mfa.AuthenticatorConfig{sms("+1 555 0100", &off)},
		},
		{
			name:       "one per kind, recovery code last",
			configured: true,
			auths:      []mfa.AuthenticatorConfig{recovery, sms("+1 555 0100", nil), sms("+1 555 0199", nil), otp},
			pages:      []string{pageSMS, pageOTP, pageRecovery},
			smsSuffix:  "+1 555 0100",
		},
		{
			name:       "first sms inactive",
			configured: true,
			auths:      []mfa.AuthenticatorConfig{sms("+1 555 0100", &off), sms("+1 555 0199", nil)},
			pages:      []string{pageSMS},
			smsSuffix:  "+1 555 0199",
		},
		{
			name:       "only a recovery code",
			configured: true,
			auths:      []mfa.AuthenticatorConfig{recovery},
			pages:      []string{pageRecovery},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mfaMethods(mfa.UserConfig{Authenticators: tt.auths}, tt.configured)
			var pages []string
			for _, m := range got {
				pages = append(pages, m.page)
				assert.NotContains(t, m.shown, "%")
				if m.page == pageSMS {
					assert.Regexp(t, regexp.QuoteMeta(tt.smsSuffix)+"$", m.shown)
				}
			}
			assert.Equal(t, tt.pages, pages)
		})
	}
}

func renderMFAPage(t *testing.T, data mfaPageData) string {
	t.Helper()
	w := httptest.NewRecorder()
	writeMFAPage(w, http.StatusOK, data)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	return w.Body.String()
}

var buttonValueRe = regexp.MustCompile(`<button type="submit" name="action" value="([^"]*)"`)

func buttonValues(body string) []string {
	var out []string
	for _, m := range buttonValueRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestMFAPage_Challenge(t *testing.T) {
	all := mfaMethods(mfa.UserConfig{}, false)
	require.Len(t, all, len(mfaKinds))
	want := map[string][]string{
		pageOTP:      {actionDefault, actionPick},
		pageSMS:      {actionDefault, actionResendCode, actionPick},
		pageVoice:    {actionDefault, actionResendCode, actionPick},
		pageEmail:    {actionDefault, actionResendCode, actionPick},
		pagePush:     {actionContinue, actionResendPush, actionEnterOTP, actionPick},
		pageRecovery: {actionDefault, actionPick},
	}
	for _, m := range all {
		t.Run(m.page, func(t *testing.T) {
			body := renderMFAPage(t, challengePage(m, all))
			text := html.UnescapeString(body)
			assert.Contains(t, text, "<title>"+titleChallenge+"</title>")
			assert.Contains(t, text, "<h1>"+titleChallenge+"</h1>")
			assert.Contains(t, text, m.shown)
			assert.Contains(t, text, ">"+buttonPick+"</button>")
			if m.resend != "" {
				assert.Contains(t, text, ">"+m.resend+"</button>")
			}
			assert.Contains(t, text, `<p class="hint">`+m.hint+"</p>")
			assert.Equal(t, want[m.page], buttonValues(body))
			// Only the first button is primary.
			assert.Equal(t, len(want[m.page])-1, len(regexp.MustCompile(`class="alt"`).FindAllString(body, -1)))
			if m.page == pagePush {
				assert.NotContains(t, body, `type="text"`)
				assert.Contains(t, text, buttonResponded)
				assert.Contains(t, text, buttonEnterOTP)
			} else {
				assert.Contains(t, body, `<input id="code" name="code" type="text"`)
				assert.Contains(t, text, m.label)
				assert.Contains(t, text, buttonContinue)
			}

			single := buttonValues(renderMFAPage(t, challengePage(m, []mfaMethod{m})))
			assert.NotContains(t, single, actionPick)
			assert.NotContains(t, single, actionEnterOTP)
		})
	}

	t.Run("push without otp", func(t *testing.T) {
		methods := mfaMethods(mfa.UserConfig{Authenticators: []mfa.AuthenticatorConfig{
			{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelPush},
			{Type: mfa.TypeRecoveryCode},
		}}, true)
		require.Len(t, methods, 2)
		body := renderMFAPage(t, challengePage(methods[0], methods))
		assert.Equal(t, []string{actionContinue, actionResendPush, actionPick}, buttonValues(body))
	})
}

func TestMFAPage_PickerAndNewCode(t *testing.T) {
	all := mfaMethods(mfa.UserConfig{}, false)

	body := renderMFAPage(t, pickerPage(all))
	text := html.UnescapeString(body)
	assert.Contains(t, text, "<h1>"+titlePicker+"</h1>")
	assert.Equal(t,
		[]string{"otp", "sms", "voice", "email", "push-notification", "recovery-code", actionBack},
		buttonValues(body))
	for _, m := range all {
		assert.Contains(t, text, ">"+m.button+"</button>")
	}
	assert.Contains(t, text, ">"+buttonBack+"</button>")
	assert.Equal(t, len(all)+1, len(regexp.MustCompile(`class="alt"`).FindAllString(body, -1)))

	body = renderMFAPage(t, newCodePage())
	text = html.UnescapeString(body)
	assert.Contains(t, text, "<h1>"+titleSaveCode+"</h1>")
	assert.Contains(t, text, textSaveCode)
	assert.Contains(t, body, "<strong>"+mfa.AcceptedRecoveryCode+"</strong>")
	assert.Contains(t, body, `<input id="saved" name="saved" type="checkbox" value="on">`)
	assert.Contains(t, text, labelSaveCode)
	assert.Contains(t, text, hintNewCode)
	assert.NotContains(t, body, `type="text"`)
	assert.NotContains(t, body, `class="alt"`)
	assert.Equal(t, []string{actionDefault}, buttonValues(body))
}

func TestMFAPage_EscapesName(t *testing.T) {
	name := `<script>alert(1)</script>"'`
	methods := mfaMethods(mfa.UserConfig{Authenticators: []mfa.AuthenticatorConfig{
		{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelSMS, Name: name},
	}}, true)
	require.Len(t, methods, 1)
	body := renderMFAPage(t, challengePage(methods[0], methods))
	assert.NotContains(t, body, "<script>")
	assert.Contains(t, html.UnescapeString(body), name)
}

func TestMFAPage_Error(t *testing.T) {
	data := newCodePage()
	assert.NotContains(t, renderMFAPage(t, data), `class="error"`)

	data.Error = errCodeUnsaved
	assert.Contains(t, html.UnescapeString(renderMFAPage(t, data)),
		`<div class="error" role="alert">`+errCodeUnsaved+"</div>")
}

func TestMFAPage_KeepsValue(t *testing.T) {
	data := challengePage(newMFAMethod(mfaKinds[0], ""), nil)
	data.Value = "12ab"
	assert.Contains(t, renderMFAPage(t, data), `value="12ab">`)
}

func TestFragmentListsEveryMFAPage(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromData(Fragment)
	require.NoError(t, err)
	item := doc.Paths.Value("/u/{page}")
	require.NotNil(t, item)
	for _, op := range []*openapi3.Operation{item.Get, item.Post} {
		require.NotNil(t, op)
		page := op.Parameters.GetByInAndName(openapi3.ParameterInPath, "page")
		require.NotNil(t, page)
		assert.ElementsMatch(t, loginMFAPages, page.Schema.Value.Enum)
	}
}

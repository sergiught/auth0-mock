package ui_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/ui"
)

const wantCSP = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; " +
	"style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"

func serve(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	r := chi.NewRouter()
	ui.Mount(r)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestIndexServedWithSecurityHeaders(t *testing.T) {
	rec := serve(t, "/ui/")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Equal(t, wantCSP, rec.Header().Get("Content-Security-Policy"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "no-cache", rec.Header().Get("Cache-Control"))
}

func TestBareUIRedirectsToSlash(t *testing.T) {
	rec := serve(t, "/ui")
	assert.Equal(t, http.StatusMovedPermanently, rec.Code)
	assert.Equal(t, "/ui/", rec.Header().Get("Location"))
}

func TestAssetContentTypes(t *testing.T) {
	rec := serve(t, "/ui/app.js")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/javascript")
	assert.Equal(t, wantCSP, rec.Header().Get("Content-Security-Policy"))

	rec = serve(t, "/ui/fonts/Geist-Variable.woff2")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "font/woff2", rec.Header().Get("Content-Type"))
}

func TestUnknownAndTraversalNotServed(t *testing.T) {
	assert.Equal(t, http.StatusNotFound, serve(t, "/ui/nope.js").Code)
	for _, target := range []string{"/ui/../go.mod", "/ui/%2e%2e/go.mod", "/ui/..%2fgo.mod", "/ui/fonts/..%2f..%2fui.go"} {
		assert.NotEqualf(t, http.StatusOK, serve(t, target).Code, "traversal %q", target)
	}
}

func TestIndexHasNoInlineScript(t *testing.T) {
	body := serve(t, "/ui/").Body.String()
	assert.Contains(t, body, `/ui/theme-init.js`)
	assert.Contains(t, body, `type="module" src="/ui/app.js"`)
}

func TestNoEmbeddedHTMLHasInlineScript(t *testing.T) {
	tag := regexp.MustCompile(`(?is)<script\b[^>]*>`)
	seen := 0
	err := fs.WalkDir(ui.Static(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		b, err := fs.ReadFile(ui.Static(), p)
		require.NoError(t, err)
		seen++
		scripts := tag.FindAllString(string(b), -1)
		require.NotEmptyf(t, scripts, "%s has no script", p)
		for _, s := range scripts {
			assert.Containsf(t, s, "src=", "%s has an inline script: %s", p, s)
		}
		return nil
	})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, seen, 2)
}

func TestCallbackPageServedWithCSP(t *testing.T) {
	rec := serve(t, "/ui/callback.html")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Equal(t, wantCSP, rec.Header().Get("Content-Security-Policy"))
}

func TestEmbeddedFilesAvoidBannedSinks(t *testing.T) {
	banned := []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "dangerouslySetInnerHTML", "window.confirm", "alert(", "prompt("}
	n := 0
	err := fs.WalkDir(ui.Static(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, "vendor/") || strings.HasSuffix(p, ".woff2") {
			return err
		}
		b, err := fs.ReadFile(ui.Static(), p)
		require.NoError(t, err)
		n++
		for _, s := range banned {
			assert.NotContainsf(t, string(b), s, "%s contains %s", p, s)
		}
		return nil
	})
	require.NoError(t, err)
	assert.Positive(t, n)
}

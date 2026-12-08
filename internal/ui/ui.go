// Package ui serves the embedded web app at /ui/.
package ui

import (
	"embed"
	"io/fs"
	"net/http"

	"github.com/go-chi/chi/v5"
)

//go:embed all:static
var staticFS embed.FS

// csp lets the page load scripts only from itself and the jsDelivr CDN (the pinned Scalar bundle).
const csp = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; " +
	"style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"

// Static returns the embedded static tree rooted at its top level.
func Static() fs.FS {
	return mustSub(staticFS, "static")
}

// mustSub returns the subtree of fsys at dir and panics if dir is not valid.
func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic("ui: embedded static tree missing: " + err.Error())
	}
	return sub
}

// Mount registers the web app under /ui/ and the redirects from / and /docs.
func Mount(r chi.Router) {
	r.Method(http.MethodGet, "/", http.RedirectHandler("/ui/", http.StatusFound))
	r.Method(http.MethodGet, "/docs", http.RedirectHandler("/ui/#/api", http.StatusFound))
	r.Method(http.MethodGet, "/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently))
	files := http.StripPrefix("/ui/", http.FileServerFS(Static()))
	r.Method(http.MethodGet, "/ui/*", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, req)
	}))
}

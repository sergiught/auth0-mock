module github.com/sergiught/auth0-mock/examples/sdk

go 1.26.10

require (
	github.com/auth0/go-auth0/v3 v3.15.0
	github.com/sergiught/auth0-mock v0.231.0
)

require (
	github.com/PuerkitoBio/rehttp v1.4.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/goccy/go-json v0.12.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/lestrrat-go/blackmagic v1.0.4 // indirect
	github.com/lestrrat-go/dsig v1.5.0 // indirect
	github.com/lestrrat-go/dsig-secp256k1 v1.0.0 // indirect
	github.com/lestrrat-go/httpcc v1.0.1 // indirect
	github.com/lestrrat-go/httprc/v3 v3.0.6 // indirect
	github.com/lestrrat-go/jwx/v3 v3.5.2 // indirect
	github.com/lestrrat-go/option/v2 v2.0.0 // indirect
	github.com/segmentio/asm v1.2.1 // indirect
	github.com/valyala/fastjson v1.6.10 // indirect
	go.devnw.com/structs v1.0.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Local-path replace so `go run .` from this directory picks up the
// in-tree SDK rather than the (eventually-published) module from the
// proxy. Downstream consumers copying this example into their own
// project should drop the replace and pin a real version instead, e.g.
//   require github.com/sergiught/auth0-mock v0.226.0
replace github.com/sergiught/auth0-mock => ../..

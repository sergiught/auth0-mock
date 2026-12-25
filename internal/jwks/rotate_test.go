package jwks

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mintOne(t *testing.T, ks *KeySet) string {
	t.Helper()
	tok, err := ks.Mint(MintOpts{Subject: "u", Audience: []string{"a"}, TTL: time.Hour})
	require.NoError(t, err)
	return tok
}

func rotate(t *testing.T, ks *KeySet, revokePrevious bool) []string {
	t.Helper()
	published, err := ks.Rotate(revokePrevious)
	require.NoError(t, err)
	return published
}

func jwksKids(t *testing.T, ks *KeySet) []string {
	t.Helper()
	var doc jwks
	require.NoError(t, json.Unmarshal(ks.JWKSJSON(), &doc))
	kids := make([]string, len(doc.Keys))
	for i, k := range doc.Keys {
		kids[i] = k.Kid
	}
	return kids
}

func headerKid(t *testing.T, tok string) string {
	t.Helper()
	parsed, _, err := jwt.NewParser().ParseUnverified(tok, jwt.MapClaims{})
	require.NoError(t, err)
	kid, _ := parsed.Header["kid"].(string)
	return kid
}

func TestRotateSignsWithTheNewKey(t *testing.T) {
	ks := newTestKeySet(t)
	old := ks.KeyID()
	oldDoc := ks.JWKSJSON()
	oldDocCopy := string(oldDoc)

	published := rotate(t, ks, false)

	assert.NotEqual(t, old, ks.KeyID())
	assert.Equal(t, []string{ks.KeyID(), old}, published)
	assert.Equal(t, published, jwksKids(t, ks))
	assert.Equal(t, ks.KeyID(), headerKid(t, mintOne(t, ks)))
	assert.Equal(t, oldDocCopy, string(oldDoc), "a document handed out earlier must not change")

	second := ks.KeyID()
	published = rotate(t, ks, false)
	assert.Equal(t, []string{ks.KeyID(), second, old}, published, "newest first")
	assert.Equal(t, published, jwksKids(t, ks))
}

func TestRotateKeepsOldTokensValid(t *testing.T) {
	ks := newTestKeySet(t)
	first := mintOne(t, ks)
	rotate(t, ks, false)
	second := mintOne(t, ks)
	rotate(t, ks, false)

	for _, tok := range []string{first, second, mintOne(t, ks)} {
		_, err := ks.Verify(tok, VerifyOpts{})
		require.NoError(t, err)
	}
}

func TestRotateRevokePreviousRefusesOldTokens(t *testing.T) {
	ks := newTestKeySet(t)
	old := []string{mintOne(t, ks)}
	rotate(t, ks, false)
	old = append(old, mintOne(t, ks))
	rotate(t, ks, false)
	old = append(old, mintOne(t, ks))

	published := rotate(t, ks, true)

	assert.Equal(t, []string{ks.KeyID()}, published)
	assert.Equal(t, published, jwksKids(t, ks))
	for _, tok := range old {
		_, err := ks.Verify(tok, VerifyOpts{})
		assert.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	}
	_, err := ks.Verify(mintOne(t, ks), VerifyOpts{})
	require.NoError(t, err)
}

func TestResetGoesBackToTheBootKey(t *testing.T) {
	ks := newTestKeySet(t)
	bootID, bootDoc := ks.KeyID(), string(ks.JWKSJSON())
	bootTok := mintOne(t, ks)
	rotate(t, ks, true)
	rotated := mintOne(t, ks)

	ks.Reset()

	assert.Equal(t, bootID, ks.KeyID())
	assert.Equal(t, bootDoc, string(ks.JWKSJSON()))
	_, err := ks.Verify(rotated, VerifyOpts{})
	require.Error(t, err)
	_, err = ks.Verify(bootTok, VerifyOpts{})
	require.NoError(t, err)
}

func TestRotateLeavesTheKeyFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.key")
	cfg := Config{Issuer: "https://mock/", KeyFile: path}
	ks, err := NewKeySet(cfg)
	require.NoError(t, err)
	bootID := ks.KeyID()
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	for _, step := range []func(){
		func() { rotate(t, ks, false) },
		func() { rotate(t, ks, true) },
		ks.Reset,
	} {
		step()
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, before, after)
	}

	again, err := NewKeySet(cfg)
	require.NoError(t, err)
	assert.Equal(t, bootID, again.KeyID())
}

func TestWithNowHasItsOwnKeys(t *testing.T) {
	ks := newTestKeySet(t)
	bootID := ks.KeyID()
	view := ks.WithNow(time.Now)

	rotate(t, ks, true)
	assert.Equal(t, bootID, view.KeyID())
	assert.Equal(t, []string{bootID}, jwksKids(t, view))

	rotatedID := ks.KeyID()
	rotate(t, view, true)
	assert.Equal(t, rotatedID, ks.KeyID())
	assert.Equal(t, []string{rotatedID}, jwksKids(t, ks))

	late := ks.WithNow(time.Now)
	assert.Equal(t, bootID, late.KeyID())
	assert.Equal(t, []string{bootID}, jwksKids(t, late))
}

// verifyByKid checks tok against the one JWKS key that carries its kid.
func verifyByKid(doc []byte, tok string) error {
	var set jwks
	if err := json.Unmarshal(doc, &set); err != nil {
		return err
	}
	_, err := jwt.Parse(tok, func(t *jwt.Token) (any, error) {
		for _, k := range set.Keys {
			if k.Kid != t.Header["kid"] {
				continue
			}
			n, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil {
				return nil, err
			}
			return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}, nil
		}
		return nil, errors.New("kid is not in the JWKS")
	})
	return err
}

func TestRotateWhileMintingAndVerifying(t *testing.T) {
	ks := newTestKeySet(t)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				tok, err := ks.Mint(MintOpts{Subject: "u", Audience: []string{"a"}, TTL: time.Hour})
				if !assert.NoError(t, err) {
					return
				}
				_, err = ks.Verify(tok, VerifyOpts{})
				if !assert.NoError(t, err) || !assert.NoError(t, verifyByKid(ks.JWKSJSON(), tok)) {
					return
				}
			}
		})
	}
	for range 5 {
		_, err := ks.Rotate(false)
		assert.NoError(t, err)
	}
	close(done)
	wg.Wait()
}

func TestVerifyIgnoresKid(t *testing.T) {
	ks := newTestKeySet(t)
	boot := ks.priv
	rotate(t, ks, false)

	for name, kid := range map[string]any{"another kid": "nope", "the signing key's kid": ks.KeyID(), "no kid": nil} {
		t.Run(name, func(t *testing.T) {
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": "https://mock/",
				"exp": time.Now().Add(time.Hour).Unix(),
			})
			if kid != nil {
				tok.Header["kid"] = kid
			}
			signed, err := tok.SignedString(boot)
			require.NoError(t, err)
			_, err = ks.Verify(signed, VerifyOpts{})
			require.NoError(t, err)
		})
	}
}

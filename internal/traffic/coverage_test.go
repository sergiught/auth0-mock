package traffic

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/matches"
)

func TestLog_BootIsStableEightHexAndLastTracksSeq(t *testing.T) {
	l := New(4)
	t.Cleanup(l.Close)

	assert.Regexp(t, `^[0-9a-f]{8}$`, l.Boot())
	assert.Equal(t, l.Boot(), l.Boot())
	assert.NotEqual(t, l.Boot(), New(4).Boot(), "a new log gets a new boot id")

	assert.Equal(t, uint64(0), l.Last())
	l.Add(Entry{Path: "/a"})
	l.Add(Entry{Path: "/b"})
	assert.Equal(t, uint64(2), l.Last())
	l.Clear()
	assert.Equal(t, uint64(2), l.Last(), "Clear keeps the sequence")
}

func TestValidUTF8(t *testing.T) {
	cut := []byte("caf\xc3") // "é" cut after its first byte.
	assert.False(t, validUTF8(cut, false))
	assert.True(t, validUTF8(cut, true), "a rune cut off by truncation is tolerated")
	assert.False(t, validUTF8([]byte("ab\xff\xffcd"), true), "invalid bytes mid-body stay invalid")
	assert.False(t, validUTF8([]byte("\xff"), true))
	assert.True(t, validUTF8([]byte("café"), false))
}

func TestPlaceholder(t *testing.T) {
	assert.JSONEq(t, `"[12 bytes]"`, string(placeholder(12, "")))
	assert.JSONEq(t, `"[12 bytes, image/png]"`, string(placeholder(12, "image/png")))
}

func TestRedactResponseHeaders_NilAndSetCookie(t *testing.T) {
	assert.Equal(t, http.Header{}, redactResponseHeaders(nil))

	in := http.Header{"Set-Cookie": {"sid=abc"}, "X-Ok": {"1"}}
	out := redactResponseHeaders(in)
	require.Equal(t, []string{matches.RedactedValue}, out["Set-Cookie"])
	assert.Equal(t, []string{"1"}, out["X-Ok"])
	assert.Equal(t, []string{"sid=abc"}, in["Set-Cookie"], "input is not mutated")
}

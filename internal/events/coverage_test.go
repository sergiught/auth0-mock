package events

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func TestDrainableWriter_PassesThroughUntilDrained(t *testing.T) {
	rec := httptest.NewRecorder()
	d := &drainableWriter{ResponseWriter: rec}

	n, err := d.Write([]byte("live"))
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	d.Flush()
	assert.True(t, rec.Flushed)
	assert.Equal(t, "live", rec.Body.String())

	rec.Flushed = false
	d.markDrained()

	n, err = d.Write([]byte("late"))
	require.NoError(t, err)
	assert.Equal(t, 4, n, "drained writes report success")
	d.Flush()
	assert.False(t, rec.Flushed, "drained flush is suppressed")
	assert.Equal(t, "live", rec.Body.String(), "drained writes never reach the client")
}

func TestDrainableWriter_FlushWithoutFlusherIsNoop(t *testing.T) {
	d := &drainableWriter{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}}
	assert.NotPanics(t, d.Flush)
}

func TestDrainableWriter_UnwrapReachesUnderlyingWriter(t *testing.T) {
	dw := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	d := &drainableWriter{ResponseWriter: dw}
	assert.Same(t, dw, d.Unwrap())

	want := time.Unix(1700000002, 0)
	require.NoError(t, http.NewResponseController(d).SetWriteDeadline(want))
	assert.Equal(t, want, dw.deadline)
}

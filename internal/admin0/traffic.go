package admin0

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

const (
	defaultTrafficHeartbeat = 15 * time.Second
	defaultTrafficWriteTime = 10 * time.Second
)

func badTrafficParam(w http.ResponseWriter, name string) {
	httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
		name+" must be a non-negative integer", "invalid_query")
}

// listTrafficParams are the query parameters the list takes, sorted.
var listTrafficParams = []string{"clientId", "grantType", "limit", "method", "namespace", "path", "since", "status"}

// ListTrafficHandler returns the recorded traffic, oldest first, optionally
// narrowed by ?since= (entries with a higher seq), ?limit= (newest N) and the
// filters of traffic.Filter, named after the entry fields.
type ListTrafficHandler struct{ Log *traffic.Log }

func (h *ListTrafficHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q, ok := strictTrafficQuery(w, r)
	if !ok {
		return
	}

	filter, ok := trafficFilter(w, q)
	if !ok {
		return
	}

	var since uint64
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			badTrafficParam(w, "since")
			return
		}
		since = n
	}

	var limit int
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			badTrafficParam(w, "limit")
			return
		}
		limit = n
	}

	render.JSON(w, r, map[string]any{
		"size":    h.Log.Size(),
		"entries": h.Log.List(filter, since, limit),
	})
}

// trafficFilter reads the list's filters. It answers 400 on a parameter that is
// unknown, repeated or cannot match, so that a typo does not look like "no
// calls" or "all calls".
func trafficFilter(w http.ResponseWriter, q url.Values) (traffic.Filter, bool) {
	bad := func(message string) (traffic.Filter, bool) {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", message, "invalid_query")
		return traffic.Filter{}, false
	}

	for _, name := range slices.Sorted(maps.Keys(q)) {
		if !slices.Contains(listTrafficParams, name) {
			return bad(fmt.Sprintf("unknown query parameter %q (known: %s)", name, strings.Join(listTrafficParams, ", ")))
		}
		if len(q[name]) > 1 {
			return bad(name + " must be given at most once")
		}
	}

	f := traffic.Filter{
		Method:    q.Get("method"),
		Path:      q.Get("path"),
		GrantType: q.Get("grantType"),
		ClientID:  q.Get("clientId"),
	}

	if f.Path != "" && !strings.HasPrefix(f.Path, "/") {
		return bad(`path must start with "/"`)
	}
	if strings.Contains(f.Path, "{") {
		return bad(`path must be a concrete path without "{"; /admin0/journal matches templates`)
	}

	// An empty namespace is a filter too: the calls outside any namespace.
	if q.Has("namespace") {
		namespace := q.Get("namespace")
		f.Namespace = &namespace
	}

	if v := q.Get("status"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			badTrafficParam(w, "status")
			return traffic.Filter{}, false
		}
		f.Status = &n
	}

	return f, true
}

// strictTrafficQuery parses the raw query, answering 400 on a malformed pair
// or a repeated since or limit, which URL.Query would silently drop or ignore.
func strictTrafficQuery(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
			"query string is malformed", "invalid_query")
		return nil, false
	}

	for _, name := range []string{"since", "limit"} {
		if len(q[name]) > 1 {
			httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request",
				name+" must be given at most once", "invalid_query")
			return nil, false
		}
	}

	return q, true
}

// DeleteTrafficHandler drops every recorded entry.
type DeleteTrafficHandler struct{ Log *traffic.Log }

func (h *DeleteTrafficHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Log.Clear()
	w.WriteHeader(http.StatusNoContent)
}

// StreamTrafficHandler streams traffic entries as server-sent events. A
// Last-Event-ID header (or ?since=) replays buffered entries first. Frame ids
// are "<boot>-<seq>"; an id from another boot (a restart) replays everything. Zero
// Heartbeat means 15 s. Each frame write must finish within WriteTimeout
// (zero means 10 s), otherwise the stream ends so a stalled client cannot
// hold the handler forever.
type StreamTrafficHandler struct {
	Log          *traffic.Log
	Heartbeat    time.Duration
	WriteTimeout time.Duration
}

func (h *StreamTrafficHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	since, replay, ok := streamCursor(w, r, h.Log)
	if !ok {
		return
	}

	// The stream is long-lived: lift the server's write deadline.
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		httperr.WriteMgmt(w, http.StatusInternalServerError, "Internal Server Error",
			"could not clear write deadline: "+err.Error(), "internal_error")
		return
	}

	// Subscribe before replaying so nothing added in between is missed;
	// lastSent de-duplicates the overlap.
	ch, cancel := h.Log.Subscribe()
	defer cancel()

	sw := &trafficWriter{w: w, rc: rc, lastSent: since, timeout: h.writeTimeout(), boot: h.Log.Boot()}

	// The first flush sends the headers; bound it like every other frame.
	if !sw.arm() {
		return
	}

	writeStreamHeaders(w)

	if !sw.flush() {
		return
	}

	if !h.replay(sw, since, replay) {
		return
	}

	tick := time.NewTicker(h.heartbeatInterval())
	defer tick.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.Log.Done():
			return
		case e, open := <-ch:
			// A closed channel means the log dropped this subscriber for
			// being too slow; the client reconnects with Last-Event-ID.
			if !open || !sw.send(e) {
				return
			}
		case <-tick.C:
			if !sw.heartbeat() {
				return
			}
		}
	}
}

// replay sends the entries after since when asked to. It reports whether the
// stream is still writable.
func (h *StreamTrafficHandler) replay(sw *trafficWriter, since uint64, replay bool) bool {
	if replay {
		for _, e := range h.Log.List(traffic.Filter{}, since, 0) {
			if !sw.send(e) {
				return false
			}
		}
	}

	return true
}

func writeStreamHeaders(w http.ResponseWriter) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
}

func (h *StreamTrafficHandler) writeTimeout() time.Duration {
	if h.WriteTimeout <= 0 {
		return defaultTrafficWriteTime
	}

	return h.WriteTimeout
}

func (h *StreamTrafficHandler) heartbeatInterval() time.Duration {
	if h.Heartbeat <= 0 {
		return defaultTrafficHeartbeat
	}
	return h.Heartbeat
}

// trafficWriter writes SSE frames, skipping entries at or below lastSent.
type trafficWriter struct {
	w        http.ResponseWriter
	rc       *http.ResponseController
	lastSent uint64
	timeout  time.Duration
	boot     string
}

// arm bounds the next write and flush; false means the stream must end.
func (t *trafficWriter) arm() bool {
	err := t.rc.SetWriteDeadline(time.Now().Add(t.timeout))

	return err == nil || errors.Is(err, http.ErrNotSupported)
}

// disarm lifts the deadline once a frame is flushed, so an idle stream is
// not reset between frames.
func (t *trafficWriter) disarm() bool {
	err := t.rc.SetWriteDeadline(time.Time{})

	return err == nil || errors.Is(err, http.ErrNotSupported)
}

// flush flushes the frame and lifts the write deadline.
func (t *trafficWriter) flush() bool {
	return t.rc.Flush() == nil && t.disarm()
}

// send writes and flushes one entry; false means the client is gone.
func (t *trafficWriter) send(e traffic.Entry) bool {
	if e.Seq <= t.lastSent {
		return true
	}
	data, err := json.Marshal(e)
	if err != nil {
		return true // Skip an unencodable entry and carry on.
	}
	if !t.arm() {
		return false
	}

	if _, err := fmt.Fprintf(t.w, "id: %s-%d\nevent: entry\ndata: %s\n\n", t.boot, e.Seq, data); err != nil {
		return false
	}
	t.lastSent = e.Seq
	return t.flush()
}

func (t *trafficWriter) heartbeat() bool {
	if !t.arm() {
		return false
	}

	if _, err := fmt.Fprint(t.w, ": ping\n\n"); err != nil {
		return false
	}
	return t.flush()
}

// streamCursor reads the replay cursor: Last-Event-ID wins over ?since=. It
// writes a 400 and returns ok=false when the value is invalid. Last-Event-ID
// is "<boot>-<seq>" or a plain number; an id from another boot replays all.
func streamCursor(w http.ResponseWriter, r *http.Request, log *traffic.Log) (since uint64, replay, ok bool) {
	q, ok := strictTrafficQuery(w, r)
	if !ok {
		return 0, false, false
	}

	name, raw := "since", q.Get("since")
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		name, raw = "Last-Event-ID", v
	}
	if raw == "" {
		return 0, false, true
	}

	boot, num, hasBoot := strings.Cut(raw, "-")
	if !hasBoot || name != "Last-Event-ID" {
		boot, num = "", raw
	}

	n, err := strconv.ParseUint(num, 10, 64)
	if err != nil || (hasBoot && name == "Last-Event-ID" && boot == "") {
		badTrafficParam(w, name)
		return 0, false, false
	}

	// An id from another boot, or a cursor ahead of the log, comes from before
	// a restart: replay everything.
	if (boot != "" && boot != log.Boot()) || n > log.Last() {
		n = 0
	}

	return n, true, true
}

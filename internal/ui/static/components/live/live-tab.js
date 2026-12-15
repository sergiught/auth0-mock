import { html, useState, useEffect, useRef, useContext, useMemo, useCallback } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { matchesFilter, mergeEntries, isReset, restartAction, eventBoot, pushCapped, visibleEntries } from '/ui/lib/feed.js';
import { loadFilters, saveFilters } from '/ui/lib/live.js';
import { shouldRefresh, throttle } from '/ui/lib/panels.js';
import { safeStorage } from '/ui/lib/storage.js';
import { Dialog } from '/ui/components/dialog.js';
import { Toolbar } from './toolbar.js';
import { Feed } from './feed.js';
import { Detail } from './detail.js';
import { StubEditor } from './stub-editor.js';
import { SideRail } from './side-rail.js';

const FRESH_MAX = 30;
const REFRESH_MS = 500;

function pulseWordmark() {
  const el = document.querySelector('.wordmark');
  if (!el) return;
  el.classList.remove('pulse');
  void el.offsetWidth;
  el.classList.add('pulse');
}

function EmptyState() {
  const { toast } = useContext(App);
  const cmd = `curl -X POST ${location.origin}/oauth/token \\\n  -d grant_type=client_credentials \\\n  -d client_id=my-app \\\n  -d client_secret=secret`;
  const copy = () => {
    const done = () => toast('Copied');
    const fail = () => toast('Copy failed, select the text instead');
    if (navigator.clipboard) navigator.clipboard.writeText(cmd).then(done, fail); else fail();
  };
  return html`<div class="card glass empty">
    <h1 class="card-title">Waiting for traffic</h1>
    <p class="muted">Send any request to the mock and it shows up here live. Try a token:</p>
    <pre class="curl">${cmd}</pre>
    <button type="button" class="btn" onClick=${copy}>Copy curl</button>
  </div>`;
}

export function LiveTab() {
  const { namespace, setNamespace, toast } = useContext(App);
  const [loadError, setLoadError] = useState('');
  const [cap, setCap] = useState(null); // null while loading, 0 when recording is off
  const [entries, setEntries] = useState([]);
  const [fresh, setFresh] = useState(new Set());
  const [connected, setConnected] = useState(false);
  const [dropped, setDropped] = useState(false); // stream errored at least once
  const [stubFor, setStubFor] = useState(null);
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const [selected, setSelected] = useState(null);
  const [filters, setFiltersState] = useState(() => loadFilters(safeStorage));
  const [confirmClear, setConfirmClear] = useState(false);
  const [ask, setAsk] = useState(null); // {title, body, label, run} for a rail confirm
  const [tick, setTick] = useState(0);
  const buffer = useRef([]);
  const pausedRef = useRef(false);
  const raf = useRef(0);
  const capRef = useRef(0);
  const lastSeq = useRef(0);
  const boot = useRef('');
  const pendingTotal = useRef(0);
  const nsRef = useRef(namespace);
  nsRef.current = namespace;
  const refreshRail = useMemo(() => throttle(() => setTick((n) => n + 1), REFRESH_MS), []);
  useEffect(() => refreshRail.cancel, [refreshRail]);

  const setFilters = useCallback((f) => { saveFilters(safeStorage, f); setFiltersState(f); }, []);

  const flush = useCallback(() => {
    raf.current = 0;
    const batch = buffer.current;
    if (!batch.length) return;
    buffer.current = [];
    pendingTotal.current = 0;
    setPending(0);
    setEntries((list) => mergeEntries(list, batch, capRef.current));
    setFresh(batch.length <= FRESH_MAX ? new Set(batch.map((e) => e.seq)) : new Set());
    pulseWordmark();
  }, []);
  useEffect(() => {
    let es;
    let gone = false;
    fetch('/admin0/traffic?limit=1').then((r) => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then((body) => {
      if (gone) return;
      if (typeof body.size !== 'number') throw new Error('the response has no log size');
      capRef.current = body.size;
      setCap(body.size);
      if (!body.size) return;
      es = new EventSource('/admin0/traffic/stream?since=0');
      es.onopen = () => setConnected(true);
      es.onerror = () => { setDropped(true); setConnected(es.readyState === EventSource.OPEN); };
      es.addEventListener('entry', (ev) => {
        const entry = JSON.parse(ev.data);
        // After a mock restart seqs start over, so a kept selection would
        // point at a different request: drop it.
        const restart = restartAction(boot.current, lastSeq.current, ev.lastEventId, entry.seq);
        if (restart === 'boot') {
          // The SSE id is "<boot>-<seq>"; a new boot is a restart even when the seqs look continuous.
          buffer.current = [];
          pendingTotal.current = 0;
          setPending(0);
          setEntries([]);
          setSelected(null);
          refreshRail();
        } else if (restart === 'seq') {
          setSelected(null);
          refreshRail();
        }
        boot.current = eventBoot(ev.lastEventId) || boot.current;
        lastSeq.current = entry.seq;
        // While paused the buffer keeps only what the feed could retain; the counter keeps the true total.
        pushCapped(buffer.current, entry, capRef.current);
        pendingTotal.current += 1;
        if (shouldRefresh(entry, nsRef.current)) refreshRail();
        if (pausedRef.current) setPending(pendingTotal.current);
        else if (!raf.current) raf.current = requestAnimationFrame(flush);
      });
    }).catch((e) => { if (!gone) { setLoadError(e.message); setCap(0); } });
    return () => {
      gone = true;
      if (es) es.close();
      if (raf.current) cancelAnimationFrame(raf.current);
    };
  }, [flush, refreshRail]);

  const togglePause = () => {
    const next = !paused;
    pausedRef.current = next;
    setPaused(next);
    if (!next) flush();
  };

  const clear = async () => {
    setConfirmClear(false);
    try {
      const resp = await fetch('/admin0/traffic', { method: 'DELETE' });
      if (!resp.ok) throw new Error(String(resp.status));
      buffer.current = [];
      pendingTotal.current = 0;
      setPending(0);
      setEntries([]);
      setSelected(null);
    } catch (e) {
      toast('Could not clear the log: ' + e.message);
    }
  };

  const rows = useMemo(() => entries.filter((e) => isReset(e) || matchesFilter(e, { ...filters, namespace })), [entries, filters, namespace]);

  if (cap === null) return html`<section class="live"></section>`;
  if (loadError) {
    return html`<section class="page"><div class="card glass center">
      <h1 class="card-title">Could not load the traffic log</h1>
      <p class="muted">${loadError}. Reload the page to try again.</p>
    </div></section>`;
  }
  if (cap === 0) {
    return html`<section class="page"><div class="card glass center">
      <h1 class="card-title">Recording is off</h1>
      <p class="muted">Recording is off (TRAFFIC_LOG_SIZE=0). Set TRAFFIC_LOG_SIZE to a positive number and restart the mock to see requests here.</p>
    </div></section>`;
  }

  const { shown, hidden } = visibleEntries(rows);
  const selectedEntry = entries.find((e) => e.seq === selected) || null;
  const total = entries.filter((e) => !isReset(e)).length;
  const nsEmpty = namespace !== '*' && total > 0 && !entries.some((e) => !isReset(e) && (e.namespace || '') === namespace);
  return html`<section class="live">
    <div class="live-feed glass">
      <${Toolbar} filters=${filters} setFilters=${setFilters} paused=${paused} pending=${pending} onTogglePause=${togglePause} onClear=${() => setConfirmClear(true)} connected=${connected || !dropped} canClear=${entries.length > 0} />
      ${total === 0 && !paused ? html`<${EmptyState} />` : rows.length === 0
        ? (nsEmpty
          ? html`<div class="center pad"><p class="muted">No requests in namespace ${namespace || 'default'}.</p><button type="button" class="btn2" onClick=${() => setNamespace('*')}>Show all namespaces</button></div>`
          : html`<p class="muted center pad">No requests match the filters.</p>`)
        : html`<${Feed} rows=${shown} selected=${selected} fresh=${fresh} showNamespace=${namespace === '*'} onSelect=${setSelected} />`}
      ${hidden > 0 ? html`<p class="feed-cap muted center" role="status">Showing the newest ${shown.length} of ${rows.length}. Filter or clear to see more.</p>` : null}
    </div>
    <div class="live-detail glass" data-selected=${selectedEntry ? selectedEntry.seq : ''}>
      <${Detail} entry=${selectedEntry} onCreateStub=${() => setStubFor(selectedEntry)} />
    </div>
    <aside class="live-rail"><${SideRail} tick=${tick} confirm=${setAsk} /></aside>
    ${stubFor ? html`<${StubEditor} entry=${stubFor} onClose=${() => setStubFor(null)} />` : null}
    ${ask ? html`<${Dialog} title=${ask.title} onClose=${() => setAsk(null)}
      actions=${html`<button type="button" class="btn2" onClick=${() => setAsk(null)}>Cancel</button><button type="button" class="btn" onClick=${() => { const run = ask.run; setAsk(null); run(); }}>${ask.label}</button>`}>
      <p class="muted">${ask.body}</p><//>` : null}
    ${confirmClear ? html`<${Dialog} title="Clear the traffic log?" onClose=${() => setConfirmClear(false)}
      actions=${html`<button type="button" class="btn2" onClick=${() => setConfirmClear(false)}>Cancel</button><button type="button" class="btn" onClick=${clear}>Clear</button>`}>
      <p class="muted">This removes every recorded request for all namespaces.</p><//>` : null}
  </section>`;
}

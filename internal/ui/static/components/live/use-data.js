import { useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';

// useData runs `load` whenever `active` turns true or `deps` change, and keeps the last data
// on screen while it reloads. Returns {data, error, reload}.
export function useData(load, active, deps) {
  const [state, setState] = useState({ data: null, error: '' });
  const [n, setN] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;
  useEffect(() => {
    if (!active) return undefined;
    let gone = false;
    loadRef.current().then(
      (data) => { if (!gone) setState({ data, error: '' }); },
      (e) => { if (!gone) setState((s) => ({ data: s.data, error: e.message })); },
    );
    return () => { gone = true; };
  }, [active, n, ...deps]);
  return { ...state, reload: () => setN((v) => v + 1) };
}

// failure turns a non-2xx response into an Error with the API's message when it has one.
export async function failure(resp) {
  let msg = 'HTTP ' + resp.status;
  try { const body = await resp.json(); if (body && body.message) msg = body.message; } catch { /* keep status */ }
  return new Error(msg);
}

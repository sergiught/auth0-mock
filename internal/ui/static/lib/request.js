// Builds and sends the Playground's requests.
import { NS_HEADER } from './api.js';

export function nsPath(ns, path) {
  return !ns || ns === '*' ? path : `/ns/${encodeURIComponent(ns)}${path}`;
}

export function buildRequest({ method, path, form, json, headers, bearer }, ns, origin) {
  const h = { ...(headers || {}) };
  let body;
  if (form) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(form)) {
      if (v !== '' && v !== undefined && v !== null) params.append(k, v);
    }
    body = params.toString();
    h['Content-Type'] = 'application/x-www-form-urlencoded';
  } else if (json !== undefined) {
    body = JSON.stringify(json);
    h['Content-Type'] = 'application/json';
  }
  if (bearer) h.Authorization = `Bearer ${bearer}`;
  if (ns && ns !== '*') h[NS_HEADER] = ns;
  return { method, url: origin + path, headers: h, body };
}

export async function sendRequest(req) {
  const res = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body });
  const text = await res.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {
    // not JSON: keep the text
  }
  return { request: req, status: res.status, ok: res.ok, body };
}

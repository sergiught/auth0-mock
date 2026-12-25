// Builds a starter stub from a request that matched nothing.

export function stubFromEntry(entry) {
  // In a stub path a slash, a percent sign or a brace inside an ID must be escaped.
  const path = /%2f/i.test(entry.rawPath) ? entry.rawPath : entry.path.replace(/[%{}]/g, encodeURIComponent);
  return { method: entry.method, path, response: { status: 200, body: {} } };
}

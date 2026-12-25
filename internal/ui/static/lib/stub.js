// Builds a starter stub from a request that matched nothing.

export function stubFromEntry(entry) {
  // Only a slash inside an ID has to stay escaped.
  const path = /%2f/i.test(entry.rawPath) ? entry.rawPath : entry.path;
  return { method: entry.method, path, response: { status: 200, body: {} } };
}

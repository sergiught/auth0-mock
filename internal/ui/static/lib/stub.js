// Builds a starter stub from a request that matched nothing.

export function stubFromEntry(entry) {
  return { method: entry.method, path: entry.rawPath || entry.path, response: { status: 200, body: {} } };
}

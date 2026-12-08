// Hash routing: unknown hashes go to #/live.
export const ROUTES = ['live', 'playground', 'api'];

export function parseRoute(hash) {
  const name = String(hash || '').replace(/^#\/?/, '').split(/[/?]/)[0];
  return ROUTES.includes(name) ? name : 'live';
}

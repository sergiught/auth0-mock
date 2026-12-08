// Hash routing. The empty hash is Live. Any other hash that is not a known tab route
// belongs to the API tab: Scalar rewrites location.hash to its own section ids
// (#tag/..., #description/...) and has no option to prefix them.
export const ROUTES = ['live', 'playground', 'api'];

export function parseRoute(hash) {
  const raw = String(hash || '').replace(/^#\/?/, '');
  if (raw === '') return 'live';
  const name = raw.split(/[/?]/)[0];
  return ROUTES.includes(name) ? name : 'api';
}

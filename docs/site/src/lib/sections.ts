export const SECTIONS: { label: string; dir: string; href: string }[] = [
  { label: 'Get started', dir: 'getting-started', href: '/auth0-mock/getting-started/installation/' },
  { label: 'Quickstarts', dir: 'quickstarts', href: '/auth0-mock/quickstarts/http/' },
  { label: 'Guides', dir: 'guides', href: '/auth0-mock/guides/stubbing/' },
  { label: 'Reference', dir: 'reference', href: '/auth0-mock/reference/whats-mocked/' },
];

export function activeSection(routeId: string): string | undefined {
  const first = routeId.split('/')[0];
  return SECTIONS.find((s) => s.dir === first)?.dir;
}

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist');

export function readDist(relPath) {
  return readFileSync(join(dist, relPath), 'utf8');
}

export function allBuiltCss() {
  const dir = join(dist, '_astro');
  return readdirSync(dir)
    .filter((f) => f.endsWith('.css'))
    .map((f) => readFileSync(join(dir, f), 'utf8'))
    .join('\n');
}

function walk(dir, exts) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return walk(p, exts);
    return exts.some((x) => e.name.endsWith(x)) ? [p] : [];
  });
}

test('search index and llms.txt are built', () => {
  assert.ok(existsSync(join(dist, 'pagefind', 'pagefind.js')));
  assert.ok(existsSync(join(dist, 'llms.txt')));
});

test('every doc set linked from llms.txt is built and small enough to read', () => {
  const base = 'https://sergiu.dev/auth0-mock/';
  const sets = readDist('llms.txt').split('\n').map((l) => l.match(/\((\S+_llms-txt\/\S+\.txt)\)/)?.[1]).filter(Boolean);
  assert.ok(sets.length > 0, 'llms.txt links to the topic sets');
  for (const url of sets) {
    const text = readDist(url.replace(base, ''));
    // A set whose paths match no page holds only its description line.
    assert.match(text, /^# /m, url);
    assert.ok(text.length < 120_000, `${url} is ${text.length} characters`);
  }
});

test('no conformance-probe claims', () => {
  for (const f of walk(dist, ['.html'])) {
    assert.doesNotMatch(readFileSync(f, 'utf8'), /98\/98|conformance probe/i, f);
  }
});

test('aurora fonts and tokens are in the built CSS', () => {
  const css = allBuiltCss();
  for (const s of ['Geist-Variable.woff2', 'GeistMono-Variable.woff2', '--au-accent', 'prefers-reduced-motion']) {
    assert.ok(css.includes(s), `missing ${s}`);
  }
});

test('fonts are self-hosted', () => {
  assert.ok(existsSync(join(dist, 'fonts', 'Geist-Variable.woff2')));
  for (const f of walk(dist, ['.html', '.css'])) {
    assert.ok(!readFileSync(f, 'utf8').includes('fonts.googleapis.com'), f);
  }
});

function tabsHtml(rel) {
  const html = readDist(rel);
  const m = html.match(/<nav[^>]*class="[^"]*\bau-tabs\b[^"]*"[^>]*>[\s\S]*?<\/nav>/);
  assert.ok(m, `no au-tabs in ${rel}`);
  return m[0];
}

test('guide page marks the Guides tab active', () => {
  const tabs = tabsHtml('guides/stubbing/index.html');
  assert.match(tabs, /<a\b(?=[^>]*href="\/auth0-mock\/guides\/stubbing\/")(?=[^>]*aria-current="page")[^>]*>\s*Guides\s*<\/a>/);
  assert.equal((tabs.match(/aria-current="page"/g) || []).length, 1);
});

test('other pages in a section mark its tab with aria-current="true", not "page"', () => {
  const tabs = tabsHtml('guides/login-flows/index.html');
  assert.match(tabs, /<a\b(?=[^>]*href="\/auth0-mock\/guides\/stubbing\/")(?=[^>]*aria-current="true")[^>]*>\s*Guides\s*<\/a>/);
  assert.doesNotMatch(tabs, /aria-current="page"/);
});

test('homepage and 404 have no active tab', () => {
  for (const f of ['index.html', '404.html']) {
    assert.doesNotMatch(tabsHtml(f), /aria-current/, f);
  }
});

test('header shows the wordmark and DOCS badge', () => {
  const html = readDist('index.html');
  assert.match(html, /class="[^"]*\bau-wordmark\b[^"]*"[^>]*>\s*auth0-mock\s*</);
  assert.match(html, /class="[^"]*\bau-badge\b[^"]*"[^>]*>\s*DOCS\s*</);
});

test('header search button gets the glass styling', () => {
  const css = allBuiltCss();
  const m = css.match(/\.au-search[^{}]*button\[data-open-modal\][^{}]*\{[^}]*\}/g) || [];
  assert.ok(m.some((r) => r.includes('--au-panel)') && r.includes('backdrop-filter')), 'glass search rule');
  assert.ok(m.some((r) => r.includes('> kbd') || r.includes('>kbd')), 'kbd rule');
});

test('tab hrefs carry the base path', () => {
  const hrefs = [...tabsHtml('index.html').matchAll(/href="([^"]*)"/g)].map((m) => m[1]);
  assert.equal(hrefs.length, 4);
  for (const h of hrefs) assert.ok(h.startsWith('/auth0-mock/'), h);
});

test('guides sidebar is grouped', () => {
  const html = readDist('guides/stubbing/index.html');
  const start = html.indexOf('id="starlight__sidebar"');
  assert.ok(start >= 0, 'sidebar present');
  const sidebar = html.slice(start, html.indexOf('</nav>', start));
  const pos = (l) => sidebar.indexOf(`>${l}<`);
  const mocking = pos('Mocking');
  const tokens = Math.max(pos('Tokens &#38; login'), pos('Tokens &amp; login'));
  const testing = pos('Testing');
  const observing = pos('Observing');
  assert.ok(mocking >= 0 && tokens >= 0 && testing >= 0 && observing >= 0, 'group labels present');
  assert.ok(mocking < tokens && tokens < testing && testing < observing, 'labels in order');
  const guidesDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'content', 'docs', 'guides');
  const slugs = readdirSync(guidesDir).filter((f) => /\.mdx?$/.test(f)).map((f) => f.replace(/\.mdx?$/, ''));
  assert.ok(slugs.length >= 15, 'guide files found');
  for (const s of slugs) {
    const href = `href="/auth0-mock/guides/${s}/"`;
    assert.equal(sidebar.split(href).length - 1, 1, s);
  }
});

test('homepage shows the current version', () => {
  const manifest = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../../.release-please-manifest.json'), 'utf8'));
  const html = readDist('index.html');
  const re = new RegExp(`class="[^"]*\\bau-pill\\b[^"]*"[^>]*>[\\s\\S]*?v${manifest['.'].replace(/\./g, '\\.')}`);
  assert.match(html, re);
});

test('homepage pill is only the version and the features heading is exact', () => {
  const manifest = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../../.release-please-manifest.json'), 'utf8'));
  const html = readDist('index.html');
  const m = html.match(/<span[^>]*class="[^"]*\bau-pill\b[^"]*"[^>]*>([\s\S]*?)<\/span>/);
  assert.ok(m, 'pill present');
  const text = m[1].replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
  assert.equal(text, `● v${manifest['.']}`);
  assert.ok(!/MIT|single binary/.test(text));
  assert.ok(html.includes('Behaves like Auth0 to every client you point at it'));
});

test('homepage install command is the working one', () => {
  assert.ok(readDist('index.html').includes('docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest'));
});

test('homepage has screenshot, no demo video', () => {
  const html = readDist('index.html');
  assert.ok(!html.includes('<video'));
  const img = [...html.matchAll(/<img\b[^>]*>/g)].map((m) => m[0]).find((t) => /src="\/auth0-mock\/_astro\//.test(t));
  assert.ok(img, 'screenshot img');
  assert.match(img, /alt="[^"]*web UI/);
});

test('homepage sections and links', () => {
  const html = readDist('index.html');
  for (const t of ['480+', 'RS256', '~13 MB', '&lt;1 s', 'Why auth0-mock', 'Pick your stack', 'Not affiliated with Okta / Auth0']) {
    assert.ok(html.includes(t), t);
  }
  for (const h of ['getting-started/installation/', 'guides/web-ui/', 'quickstarts/http/', 'quickstarts/node/', 'quickstarts/python/', 'quickstarts/go/', 'guides/testcontainers-and-ci/']) {
    assert.ok(html.includes(`href="/auth0-mock/${h}"`), h);
  }
  assert.ok(!/98\/98|conformance/i.test(html));
});

test('code blocks use aurora frame', () => {
  const css = allBuiltCss();
  assert.ok(css.includes('var(--au-code-bg)'), 'code background token');
  assert.ok(/--ec-brdRad:\s*12px/.test(css), 'expressive code radius 12px');
  assert.ok(/--ec-brdCol:\s*var\(--au-panel-border\)/.test(css), 'expressive code border token');
});

test('light shadow, TOC nesting and opaque mobile surfaces', () => {
  const css = allBuiltCss();
  assert.ok(css.includes('--au-shadow:0 4px 24px #3c287814'), 'light shadow');
  assert.match(css, /\.right-sidebar-panel a\{[^}]*padding-inline-start:calc\(\.75rem \+ 1rem \* var\(--depth/);
  assert.ok(css.includes('--sl-color-bg-nav:var(--au-nav-solid)'));
  assert.match(css, /--au-nav-solid:#[0-9a-f]{6}/i);
});

test('untitled code blocks carry a language header and dark theme uses cyan strings', () => {
  const html = readDist('guides/event-streams/index.html');
  assert.match(html, /<figure class="frame not-content" data-aurora-lang="go">/);
  assert.ok(allBuiltCss().includes('content:attr(data-aurora-lang)'));
  assert.ok(/--0:#67E8F9/i.test(html), 'dark cyan string colour');
  assert.ok(/--0:#C4B5FF/i.test(html), 'dark violet keyword colour');
});

test('404 has no homepage hero extras', () => {
  const html = readDist('404.html');
  assert.doesNotMatch(html, /\bau-install\b|\bau-shot\b|\bau-pill\b/);
});

test('homepage wrapper opts out of markdown styles and footer links to the repo', () => {
  const html = readDist('index.html');
  assert.match(html, /class="au-home not-content"/);
  assert.match(html, /<a href="https:\/\/github\.com\/sergiught\/auth0-mock">auth0-mock · MIT<\/a>/);
});

test('light-mode accent and code strings reach AA', () => {
  const css = allBuiltCss();
  assert.match(css, /--au-accent-2:#155e75/i);
  assert.ok(!/--au-accent-2:#0891b2/i.test(css));
  const ec = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'ec.config.mjs'), 'utf8');
  assert.match(ec, /string: '#155e75'/);
});

test('homepage mono labels use Geist Mono', () => {
  const home = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'styles', 'home.css'), 'utf8');
  assert.ok(!home.includes('system-mono'));
});

test('light-mode primary hero button gets white text on the root element', () => {
  // Starlight puts data-has-hero on <html>, the same element as :root, so the
  // light rule must combine both attributes instead of using a descendant.
  const css = allBuiltCss().replace(/['"]/g, '');
  assert.match(css, /:root\[data-theme=light\]\[data-has-hero\] \.au-cta \.sl-link-button\.primary\{color:#fff\}/);
});

test('installation page keeps the "Who is this for?" section', () => {
  const html = readDist('getting-started/installation/index.html');
  assert.match(html, /Who is this for\?/);
  assert.match(html, /not for: production traffic, replacing your IdP/);
});

test('mobile menu and search dialog use the aurora solid surface', () => {
  // Starlight paints the mobile menu, mobile TOC and search dialog with --sl-color-black.
  assert.ok(allBuiltCss().includes('--sl-color-black:var(--au-nav-solid)'));
});

test('llms-full.txt homepage heading is plain text', () => {
  const llms = readDist('llms-full.txt');
  const heading = llms.split('\n').find((l) => l.startsWith('# '));
  assert.equal(heading, '# Auth0, minus the tenant. A drop-in mock for tests & local dev.');
});

test('homepage hero keeps the gradient second line', () => {
  const html = readDist('index.html');
  assert.match(html, /<h1[^>]*>Auth0, minus the tenant\.<br><span class="au-g">A drop-in mock for tests &amp; local dev\.<\/span><\/h1>/);
});

test('copy button says so when copying fails', () => {
  const dir = join(dist, '_astro');
  const scripts = readdirSync(dir).filter((f) => f.endsWith('.js')).map((f) => readFileSync(join(dir, f), 'utf8'));
  assert.ok([readDist('index.html'), ...scripts].some((s) => s.includes('Copy failed')));
});

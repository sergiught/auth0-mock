// Turns a buildRequest result into curl, Go and Node snippets.
import { quote } from './curl.js';

const goStr = (s) => JSON.stringify(String(s));

function headerEntries(req) {
  return Object.entries(req.headers || {});
}

function curl(req) {
  const parts = [`curl -X ${quote(req.method)} ${quote(req.url)}`];
  for (const [k, v] of headerEntries(req)) {
    if (k.toLowerCase() === 'authorization' && String(v).startsWith('Bearer ')) {
      parts.push(`-H "${k}: Bearer $TOKEN"`);
    } else parts.push(`-H ${quote(`${k}: ${v}`)}`);
  }
  if (req.body) parts.push(`--data-raw ${quote(req.body)}`);
  return parts.join(' \\\n  ');
}

function authValue(v, lang) {
  if (!String(v).startsWith('Bearer ')) return null;
  return lang === 'go' ? 'os.Getenv("TOKEN")' : 'process.env.TOKEN';
}

function go(req) {
  const body = req.body ? `strings.NewReader(${goStr(req.body)})` : 'nil';
  const lines = [];
  for (const [k, v] of headerEntries(req)) {
    const a = authValue(v, 'go');
    lines.push(`\treq.Header.Set(${goStr(k)}, ${a ? `"Bearer " + ${a}` : goStr(v)})`);
  }
  const imports = ['"fmt"', '"io"', '"net/http"'];
  if (req.body) imports.push('"strings"');
  if (lines.some((l) => l.includes('os.Getenv'))) imports.push('"os"');
  imports.sort();
  return `package main

import (
${imports.map((i) => `\t${i}`).join('\n')}
)

func main() {
\treq, err := http.NewRequest(${goStr(req.method)}, ${goStr(req.url)}, ${body})
\tif err != nil {
\t\tpanic(err)
\t}
${lines.join('\n')}${lines.length ? '\n' : ''}\tres, err := http.DefaultClient.Do(req)
\tif err != nil {
\t\tpanic(err)
\t}
\tdefer res.Body.Close()
\tout, _ := io.ReadAll(res.Body)
\tfmt.Println(res.StatusCode, string(out))
}
`;
}

function node(req) {
  const hs = headerEntries(req).map(([k, v]) => {
    const a = authValue(v, 'node');
    return `    ${JSON.stringify(k)}: ${a ? `\`Bearer \${${a}}\`` : JSON.stringify(String(v))},`;
  });
  const opts = [`  method: ${JSON.stringify(req.method)},`];
  if (hs.length) opts.push(`  headers: {\n${hs.join('\n')}\n  },`);
  if (req.body) opts.push(`  body: ${JSON.stringify(req.body)},`);
  return `const res = await fetch(${JSON.stringify(req.url)}, {
${opts.join('\n')}
});
console.log(res.status, await res.text());
`;
}

export function snippets(req) {
  return { curl: curl(req), go: go(req), node: node(req) };
}

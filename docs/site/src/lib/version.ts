import fs from 'node:fs';
import path from 'node:path';

// Read at build time. A JSON import is avoided because Vite's dev server
// blocks files outside the project root; both npm scripts run in docs/site.
export function siteVersion(): string {
	const file = path.resolve(process.cwd(), '../../.release-please-manifest.json');
	const manifest = JSON.parse(fs.readFileSync(file, 'utf8'));
	return `v${manifest['.']}`;
}

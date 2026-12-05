/**
 * Builds the static guide for GitHub Pages:  npm run build:static
 *
 * Copies the Login Lab pages into dist/ and marks each one with
 * <html data-mode="static">, which tells js/common.js that no server is
 * available (it then shows a "run locally" banner instead of sending requests).
 */
import { cpSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('..', import.meta.url));
const source = join(root, 'src', 'lab', 'public');
const output = join(root, 'dist');

rmSync(output, { recursive: true, force: true });
cpSync(source, output, { recursive: true });

const pages = readdirSync(output).filter((file) => file.endsWith('.html'));
for (const page of pages) {
  const path = join(output, page);
  const html = readFileSync(path, 'utf8');
  if (!html.includes('<html lang="en">')) throw new Error(`${page}: expected <html lang="en">`);
  writeFileSync(path, html.replace('<html lang="en">', '<html lang="en" data-mode="static">'));
}

// Serve files as-is (no Jekyll processing on GitHub Pages).
writeFileSync(join(output, '.nojekyll'), '');

console.log(`Static guide: ${pages.length} pages written to ${output}`);

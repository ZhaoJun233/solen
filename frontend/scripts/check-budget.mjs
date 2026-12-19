import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const FIRST_SCREEN_LIMIT_BYTES = 120 * 1024;
const TOTAL_ASSETS_LIMIT_BYTES = 180 * 1024;
const MANIFEST_FILE = 'assets-manifest.sha256';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(scriptDir, '..', 'dist');

function formatKiB(bytes) {
  return `${(bytes / 1024).toFixed(2)} KiB`;
}

const manifestPath = path.join(distDir, MANIFEST_FILE);
if (!fs.existsSync(manifestPath)) {
  process.stderr.write(`budget error: missing ${MANIFEST_FILE}\n`);
  process.exit(1);
}

const manifestLines = fs
  .readFileSync(manifestPath, 'utf8')
  .split('\n')
  .slice(1)
  .filter((line) => line.trim().length > 0);

const allFiles = manifestLines.map((line) => {
  const idx = line.indexOf('  ');
  return idx >= 0 ? line.slice(idx + 2) : '';
});

const indexHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
const firstScreenSet = new Set(['index.html']);
for (const match of indexHtml.matchAll(/\/web\/assets\/([A-Za-z0-9/._-]+)/g)) {
  firstScreenSet.add(`assets/${match[1]}`);
}

const rows = [];
let firstScreenRaw = 0;
let firstScreenGzip = 0;
let totalRaw = 0;
let totalGzip = 0;

for (const rel of allFiles) {
  const bytes = fs.readFileSync(path.join(distDir, rel));
  const gzipped = gzipSync(bytes, { level: 9 });
  const isFirstScreen = firstScreenSet.has(rel);
  totalRaw += bytes.length;
  totalGzip += gzipped.length;
  if (isFirstScreen) {
    firstScreenRaw += bytes.length;
    firstScreenGzip += gzipped.length;
  }
  rows.push({
    file: rel,
    scope: isFirstScreen ? 'first-screen' : 'deferred',
    raw: bytes.length,
    gzip: gzipped.length,
  });
}

process.stdout.write('\nSolen Web UI Asset Budget Report\n');
process.stdout.write('------------------------------------------------------------------------\n');
process.stdout.write(
  `${'Asset'.padEnd(42)} ${'Scope'.padEnd(13)} ${'Raw'.padStart(10)} ${'Gzip'.padStart(10)}\n`,
);
process.stdout.write('------------------------------------------------------------------------\n');
for (const row of rows) {
  process.stdout.write(
    `${row.file.padEnd(42)} ${row.scope.padEnd(13)} ${formatKiB(row.raw).padStart(10)} ${formatKiB(row.gzip).padStart(10)}\n`,
  );
}
process.stdout.write('------------------------------------------------------------------------\n');
process.stdout.write(
  `First-screen dedup gzip: ${formatKiB(firstScreenGzip)} / ${formatKiB(FIRST_SCREEN_LIMIT_BYTES)} (raw ${formatKiB(firstScreenRaw)})\n`,
);
process.stdout.write(
  `Total assets gzip:       ${formatKiB(totalGzip)} / ${formatKiB(TOTAL_ASSETS_LIMIT_BYTES)} (raw ${formatKiB(totalRaw)})\n\n`,
);

if (firstScreenGzip > FIRST_SCREEN_LIMIT_BYTES) {
  process.stderr.write(
    `budget error: first-screen gzip (${firstScreenGzip} B) exceeds limit (${FIRST_SCREEN_LIMIT_BYTES} B)\n`,
  );
  process.exit(1);
}
if (totalGzip > TOTAL_ASSETS_LIMIT_BYTES) {
  process.stderr.write(
    `budget error: total assets gzip (${totalGzip} B) exceeds limit (${TOTAL_ASSETS_LIMIT_BYTES} B)\n`,
  );
  process.exit(1);
}

process.stdout.write('OK: asset budgets within limits.\n');

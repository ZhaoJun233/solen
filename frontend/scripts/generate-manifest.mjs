import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MANIFEST_FILE = 'assets-manifest.sha256';
const MANIFEST_HEADER = '# solen web assets manifest v1';
const ALLOWED_ASSET_EXTS = new Set(['js', 'css', 'svg', 'png', 'ico', 'webp']);
const MAX_FILES = 256;
const MAX_FILE_BYTES = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_DEPTH = 8;

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(scriptDir, '..', 'dist');

function fail(message) {
  process.stderr.write(`manifest error: ${message}\n`);
  process.exit(1);
}

function validateRelativePath(rel) {
  if (!rel || rel.length > 256 || rel.includes('\\') || rel.startsWith('/')) {
    fail(`invalid asset path: ${rel}`);
  }
  if (!/^[A-Za-z0-9/._-]+$/.test(rel)) {
    fail(`invalid characters in asset path: ${rel}`);
  }
  if (rel === 'index.html') {
    return;
  }
  const slashIdx = rel.indexOf('/');
  if (slashIdx <= 0) {
    fail(`unexpected root file in dist: ${rel}`);
  }
  const first = rel.slice(0, slashIdx);
  const rest = rel.slice(slashIdx + 1);
  if (first !== 'assets' || !rest) {
    fail(`unexpected path outside assets/: ${rel}`);
  }
  for (const segment of rest.split('/')) {
    if (!segment || segment === '.' || segment === '..' || segment.startsWith('.') || segment.length > 128) {
      fail(`invalid path segment in: ${rel}`);
    }
  }
  const ext = path.extname(rel).slice(1).toLowerCase();
  if (ext === 'map') {
    fail(`source map file forbidden in web dist: ${rel}`);
  }
  if (!ALLOWED_ASSET_EXTS.has(ext)) {
    fail(`unsupported asset extension: ${rel}`);
  }
}

function walkDist(dir, prefix, depth, files) {
  if (depth > MAX_DEPTH) {
    fail('web dist nesting too deep');
  }
  const entries = fs.readdirSync(dir).sort();
  for (const name of entries) {
    const rel = prefix ? `${prefix}/${name}` : name;
    const fullPath = path.join(distDir, rel);
    const stat = fs.lstatSync(fullPath);
    if (stat.isSymbolicLink()) {
      fail(`symlink forbidden in web dist: ${rel}`);
    }
    if (stat.isDirectory()) {
      if (rel !== 'assets' && !rel.startsWith('assets/')) {
        fail(`unexpected directory in web dist: ${rel}`);
      }
      walkDist(fullPath, rel, depth + 1, files);
      continue;
    }
    if (!stat.isFile()) {
      fail(`unsupported file type in web dist: ${rel}`);
    }
    if (rel === MANIFEST_FILE) {
      continue;
    }
    validateRelativePath(rel);
    if (stat.size > MAX_FILE_BYTES) {
      fail(`web asset exceeds size limit: ${rel}`);
    }
    files.push(rel);
    if (files.length > MAX_FILES) {
      fail('too many web assets');
    }
  }
}

if (!fs.existsSync(distDir) || !fs.lstatSync(distDir).isDirectory()) {
  fail(`missing dist directory: ${distDir}`);
}

const files = [];
walkDist(distDir, '', 0, files);
files.sort();

if (!files.includes('index.html')) {
  fail('missing index.html in web dist');
}

const fileSet = new Set(files);
const indexHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
const refMatches = [...indexHtml.matchAll(/\/web\/assets\/([A-Za-z0-9/._-]+)/g)];
if (refMatches.length === 0) {
  fail('index.html references no /web/assets/ files');
}
for (const match of refMatches) {
  const refPath = `assets/${match[1]}`;
  if (!fileSet.has(refPath)) {
    fail(`index.html references missing web asset: ${refPath}`);
  }
}

let totalBytes = 0;
const lines = [MANIFEST_HEADER];
for (const rel of files) {
  const bytes = fs.readFileSync(path.join(distDir, rel));
  totalBytes += bytes.length;
  if (totalBytes > MAX_TOTAL_BYTES) {
    fail('web assets exceed total size limit');
  }
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  lines.push(`${sha256}  ${rel}`);
}

const manifestContent = `${lines.join('\n')}\n`;
fs.writeFileSync(path.join(distDir, MANIFEST_FILE), manifestContent, 'utf8');
process.stdout.write(`OK: wrote ${MANIFEST_FILE} with ${files.length} verified assets (${totalBytes} B raw)\n`);

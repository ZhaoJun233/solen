import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(scriptDir, '..');
const snapshotPath = path.join(frontendDir, 'openapi', 'solen-openapi.json');
const schemaPath = path.join(frontendDir, 'src', 'api', 'schema.d.ts');

function fail(message) {
  process.stderr.write(`openapi check error: ${message}\n`);
  process.exit(1);
}

if (!fs.existsSync(snapshotPath)) {
  fail(`missing OpenAPI snapshot: ${snapshotPath}`);
}
if (!fs.existsSync(schemaPath)) {
  fail(`missing generated schema: ${schemaPath}`);
}

const rawSnapshot = fs.readFileSync(snapshotPath, 'utf8');
let parsed;
try {
  parsed = JSON.parse(rawSnapshot);
} catch (err) {
  fail(`invalid JSON in ${snapshotPath}: ${err instanceof Error ? err.message : String(err)}`);
}

if (parsed.openapi !== '3.1.0') {
  fail(`expected OpenAPI 3.1.0, got ${String(parsed.openapi)}`);
}

for (const forbidden of ['payload_text', 'created_by']) {
  if (rawSnapshot.includes(forbidden)) {
    fail(`OpenAPI snapshot must never expose ${forbidden} (O2)`);
  }
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'solen-openapi-check-'));
const tmpOut = path.join(tmpDir, 'schema.d.ts');

try {
  const binPath = path.join(
    frontendDir,
    'node_modules',
    'openapi-typescript',
    'bin',
    'cli.js',
  );
  execFileSync(process.execPath, [binPath, snapshotPath, '-o', tmpOut], {
    cwd: frontendDir,
    stdio: 'pipe',
  });

  const expected = fs.readFileSync(tmpOut, 'utf8').replace(/\r\n/g, '\n');
  const actual = fs.readFileSync(schemaPath, 'utf8').replace(/\r\n/g, '\n');

  if (expected !== actual) {
    fail('src/api/schema.d.ts has drifted from openapi/solen-openapi.json; run `npm run openapi:generate`');
  }

  process.stdout.write('OK: OpenAPI 3.1.0 snapshot and src/api/schema.d.ts are in sync (zero drift).\n');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

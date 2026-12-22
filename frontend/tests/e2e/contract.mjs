import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../../dist');
const SNAPSHOT_PATH = path.resolve(__dirname, '../../openapi/solen-openapi.json');

const common = { service: 'solend', version: '0.1.0', timestamp_unix: 1 };
const statusBody = {
  ...common,
  ready: true,
  components: { storage: true },
  channels: [],
  providers: [],
  runtime: {
    active_actors: 1,
    channel_count: 0,
    provider_count: 0,
    tool_count: 0,
    reminders_compiled: true,
    reminders_enabled: true,
    backpressure: { mailbox_full: 0, dropped_turns: 0 },
    rss_kib: null,
    token_budget: null,
  },
};

function variant(base, patch, remove = []) {
  const copy = JSON.parse(base);
  Object.assign(copy, patch);
  for (const key of remove) delete copy[key];
  return JSON.stringify(copy);
}

export async function openApiContractExport(browser) {
  const snapshotText = fs.readFileSync(SNAPSHOT_PATH, 'utf8');
  const cases = [
    { label: 'valid-snapshot', contentType: 'application/json', body: snapshotText, valid: true },
    { label: 'empty-object', contentType: 'application/json; charset=utf-8', body: '{}', valid: false },
    { label: 'missing-paths', contentType: 'application/json', body: variant(snapshotText, {}, ['paths']), valid: false },
    { label: 'wrong-version', contentType: 'application/json', body: variant(snapshotText, { openapi: '3.0.0' }), valid: false },
    { label: 'wrong-info-type', contentType: 'application/json', body: variant(snapshotText, { info: [] }), valid: false },
    { label: 'empty-components', contentType: 'application/json', body: variant(snapshotText, { components: {} }), valid: false },
    { label: 'json-seq', contentType: 'application/json-seq', body: snapshotText, valid: false },
    { label: 'comma-content-type', contentType: 'application/json, text/plain', body: snapshotText, valid: false },
    { label: 'missing-content-type', contentType: null, body: snapshotText, valid: false },
    { label: 'valid-charset', contentType: 'application/json; charset=utf-8', body: snapshotText, valid: true },
    { label: 'valid-charset-quoted', contentType: 'Application/JSON; Charset="UTF-8"', body: snapshotText, valid: true },
  ];

  let index = 0;
  const server = http.createServer((req, res) => {
    const url = req.url ?? '/';
    if (url === '/ui/' || /^\/web\/assets\/[\w.-]+$/.test(url)) {
      const file = url === '/ui/' ? 'index.html' : url.slice(5);
      const full = path.join(DIST_DIR, file);
      if (!fs.existsSync(full)) {
        res.statusCode = 404;
        res.end();
        return;
      }
      const types = { html: 'text/html; charset=utf-8', svg: 'image/svg+xml', js: 'text/javascript', css: 'text/css' };
      res.setHeader('Content-Type', types[file.split('.').pop()] ?? 'application/octet-stream');
      res.end(fs.readFileSync(full));
      return;
    }
    if (url === '/api/v1/openapi.json') {
      const entry = cases[index];
      index += 1;
      if (!entry) {
        res.statusCode = 500;
        res.end('{}');
        return;
      }
      if (entry.contentType !== null) res.setHeader('Content-Type', entry.contentType);
      res.statusCode = 200;
      res.end(entry.body);
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    if (url === '/api/v1/status') {
      res.end(JSON.stringify(statusBody));
      return;
    }
    if (url === '/readyz') {
      res.end(JSON.stringify({ ...common, status: 'ready', components: { storage: true } }));
      return;
    }
    res.end(JSON.stringify({ ...common, status: 'ok' }));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  try {
    const field = page.getByTestId('token-input');
    const button = page.getByTestId('export-openapi-btn');
    await page.goto(`${base}/ui/`, { waitUntil: 'networkidle' });
    await field.waitFor();
    await field.fill('synthetic-example-10001');
    await page.getByTestId('unlock-submit-btn').click();
    await page.getByTestId('overview-view').waitFor();

    let downloads = 0;
    page.on('download', () => {
      downloads += 1;
    });
    const results = [];
    for (const entry of cases) {
      const before = downloads;
      const received = page.waitForResponse((response) => response.url().endsWith('/api/v1/openapi.json'));
      await button.click();
      const response = await received;
      await page.waitForFunction(() => {
        const target = document.querySelector('[data-testid=export-openapi-btn]');
        return target !== null && !target.disabled;
      });
      await page.waitForLoadState('networkidle');
      const success = await page.getByText(/已导出 solen-openapi/).isVisible();
      const alerts = await page.locator('[role="alert"]').allTextContents();
      const errorShown = alerts.some((text) => /OpenAPI|application\/json|非 JSON/.test(text));
      const delta = downloads - before;
      assert.equal(response.status(), 200, `${entry.label}: status`);
      assert.equal(success, entry.valid, `${entry.label}: success notice`);
      assert.equal(errorShown, !entry.valid, `${entry.label}: error alert`);
      assert.equal(delta, entry.valid ? 1 : 0, `${entry.label}: downloads`);
      results.push({ label: entry.label, success, downloads: delta });
    }
    assert.equal(index, cases.length, 'every contract case must be exercised');
    const valid = results.filter((item) => item.success).length;
    console.log(
      `OpenAPI contract export cases: ${results.length} (${valid} valid downloads, ${results.length - valid} rejected without download)`,
    );
  } finally {
    await context.close().catch(() => {});
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

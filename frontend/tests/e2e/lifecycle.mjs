import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../../dist');

const common = { service: 'solend', version: '0.1.0', timestamp_unix: 1, components: { storage: true } };
const statusBody = (n) => JSON.stringify({
  ...common,
  ready: true,
  channels: [],
  providers: [],
  runtime: {
    active_actors: n,
    channel_count: 0,
    provider_count: 0,
    tool_count: 0,
    reminders_compiled: true,
    reminders_enabled: true,
    backpressure: { mailbox_full: 0, dropped_turns: 0 },
    rss_kib: null,
    token_budget: null,
  },
});
const errorBody = JSON.stringify({
  error: { code: 'unauthorized', kind: 'policy_denied', message: 'synthetic' },
});

async function waitUntil(predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`Timed out waiting for ${label}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

export async function unauthorizedHeadersLifecycle(browser) {
  let statusRequests = 0;
  let readyRequests = 0;
  let pending401 = null;
  let held = null;

  const release401 = () => {
    const res = pending401;
    assert.ok(res, 'status #2 must be waiting before releasing the 401');
    pending401 = null;
    res.statusCode = 401;
    held = { at: performance.now(), closed: false, closedAt: null };
    const current = held;
    res.once('close', () => {
      current.closed = true;
      current.closedAt = performance.now();
    });
    res.write(errorBody.slice(0, -1));
  };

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
    res.setHeader('Content-Type', 'application/json');
    if (url === '/api/v1/status') {
      const n = ++statusRequests;
      if (n === 2) {
        pending401 = res;
        return;
      }
      if (n > 2) {
        res.statusCode = 401;
        res.end(errorBody);
        return;
      }
      res.end(statusBody(n));
      return;
    }
    if (url === '/readyz') readyRequests += 1;
    res.end(JSON.stringify({ ...common, status: url === '/readyz' ? 'ready' : 'ok' }));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  try {
    const field = page.getByTestId('token-input');
    await page.goto(`${base}/ui/`, { waitUntil: 'networkidle' });
    await field.waitFor();
    await field.fill('synthetic-example-10001');
    await page.getByTestId('unlock-submit-btn').click();
    await page.getByTestId('overview-view').waitFor();
    await waitUntil(() => pending401 !== null, 2000, 'second status request');

    const headersSeen = page.waitForResponse(
      (response) => response.url().endsWith('/api/v1/status') && response.status() === 401,
    );
    release401();
    await headersSeen;

    // Locking must follow the 401 headers alone, without waiting for the unfinished body.
    await field.waitFor({ timeout: 2000 });
    assert.equal(await page.getByTestId('refresh-status-btn').count(), 0, 'overview must unmount after 401 lock');
    await waitUntil(() => held?.closed === true, 2000, 'server to observe the unread 401 connection close');
    assert.ok(
      held.closedAt - held.at < 2000,
      `401 connection close took ${Math.round(held.closedAt - held.at)}ms`,
    );
    await page.waitForTimeout(1200);
    assert.equal(statusRequests, 2, 'no third status request may follow the 401 lock');
    console.log(
      `Lifecycle 401-header lock: locked from headers, server close in ${Math.round(held.closedAt - held.at)}ms, ` +
        `status requests: ${statusRequests}, ready requests: ${readyRequests}`,
    );
  } finally {
    await context.close().catch(() => {});
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

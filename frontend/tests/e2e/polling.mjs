import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../../dist');

const common = { service: 'solend', version: '0.1.0', timestamp_unix: 1 };
const statusBody = (n) => JSON.stringify({
  ...common,
  ready: true,
  components: { storage: true },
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
  },
});

async function waitUntil(predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

async function startServer(handler) {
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
    handler(req, res, url);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

async function closeServer(server) {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}

async function login(page, base) {
  const field = page.getByTestId('token-input');
  await page.goto(`${base}/ui/`, { waitUntil: 'networkidle' });
  await field.waitFor();
  await field.fill('synthetic-example-10001');
  await page.getByTestId('unlock-submit-btn').click();
  await page.getByTestId('overview-view').waitFor();
}

async function singleFlightScenario(browser) {
  let statusRequests = 0;
  let readyRequests = 0;
  let heldClosed = false;
  let overlap = false;
  const { server, base } = await startServer((req, res, url) => {
    res.setHeader('Content-Type', 'application/json');
    if (url === '/api/v1/status') {
      statusRequests += 1;
      if (statusRequests === 2) {
        heldClosed = false;
        res.once('close', () => {
          heldClosed = true;
        });
        res.write(statusBody(statusRequests).slice(0, -1));
        return;
      }
      if (statusRequests >= 3 && !heldClosed) overlap = true;
      res.end(statusBody(statusRequests));
      return;
    }
    if (url === '/readyz') {
      readyRequests += 1;
      if (readyRequests === 1) {
        res.writeHead(502, { 'Content-Type': 'text/html' });
        res.end('synthetic');
        return;
      }
      res.end(JSON.stringify({ ...common, status: 'ready', components: { storage: true } }));
      return;
    }
    res.end(JSON.stringify({ ...common, status: 'ok' }));
  });
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  try {
    await login(page, base);
    const button = page.getByTestId('refresh-status-btn');
    await page.getByTestId('overview-error-banner').waitFor({ timeout: 16000 });
    await waitUntil(() => heldClosed, 2000, 'status #2 connection close');
    assert.equal(statusRequests, 2, 'readyz failure must abort the in-flight status request');
    await page.waitForFunction(() => {
      const target = document.querySelector('[data-testid=refresh-status-btn]');
      return target !== null && !target.disabled;
    });
    const before = statusRequests;
    const refreshed = page.waitForResponse(
      (response) => response.url().endsWith('/api/v1/status') && response.status() === 200,
    );
    await button.click();
    await refreshed;
    await page.waitForFunction(() => {
      const target = document.querySelector('[data-testid=refresh-status-btn]');
      return target !== null && !target.disabled;
    });
    assert.equal(statusRequests, before + 1, 'manual refresh must start exactly one new status request');
    assert.equal(overlap, false, 'same session must not overlap status requests');
    console.log(`Polling single-flight: status #2 closed before refresh, status requests ${statusRequests}, overlap false`);
  } finally {
    await context.close().catch(() => {});
    await closeServer(server);
  }
}

async function timeoutBackoffAgeScenario(browser) {
  let statusRequests = 0;
  let heldStart = null;
  let heldClosedAt = null;
  let heldClosed = false;
  const { server, base } = await startServer((req, res, url) => {
    res.setHeader('Content-Type', 'application/json');
    if (url === '/api/v1/status') {
      statusRequests += 1;
      if (statusRequests === 2) {
        heldStart = performance.now();
        heldClosed = false;
        res.once('close', () => {
          heldClosed = true;
          heldClosedAt = performance.now();
        });
        res.write(statusBody(statusRequests).slice(0, -1));
        return;
      }
      res.end(statusBody(statusRequests));
      return;
    }
    if (url === '/readyz') {
      res.end(JSON.stringify({ ...common, status: 'ready', components: { storage: true } }));
      return;
    }
    res.end(JSON.stringify({ ...common, status: 'ok' }));
  });
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  try {
    await login(page, base);
    const banner = page.getByTestId('overview-error-banner');
    const label = page.getByTestId('last-updated-label');
    await banner.waitFor({ timeout: 16000 });
    assert.match(await banner.innerText(), /超时/);
    assert.equal(heldClosed, true, 'timed-out status connection must close');
    assert.equal(statusRequests, 2);
    assert.ok(heldClosedAt !== null && heldStart !== null);
    const closeMs = Math.round(heldClosedAt - heldStart);
    assert.ok(closeMs >= 11000, `natural timeout closed after ${closeMs}ms`);
    await page.waitForFunction(() => {
      const target = document.querySelector('[data-testid=refresh-status-btn]');
      return target !== null && !target.disabled;
    });
    await page.waitForFunction(() => {
      const text = document.querySelector('[data-testid=last-updated-label]')?.textContent ?? '';
      return /上次更新/.test(text) && !/刚刚更新/.test(text);
    }, undefined, { timeout: 6000 });
    const agedLabel = await label.innerText();
    const closeAt = heldClosedAt;
    await page.waitForRequest((request) => request.url().endsWith('/api/v1/status'), { timeout: 26000 });
    const retryDelay = Math.round(performance.now() - closeAt);
    assert.ok(retryDelay >= 19000, `backoff retry delay ${retryDelay}ms must be >= 19000ms`);
    await page.waitForFunction(() => document.querySelector('[data-testid=overview-error-banner]') === null);
    await page.waitForFunction(() => {
      const text = document.querySelector('[data-testid=last-updated-label]')?.textContent ?? '';
      return /刚刚更新/.test(text);
    });
    console.log(
      `Polling timeout/backoff/age: close ${closeMs}ms, error banner shown, retry delay ${retryDelay}ms, ` +
        `aged label "${agedLabel}", recovered`,
    );
  } finally {
    await context.close().catch(() => {});
    await closeServer(server);
  }
}

export async function statusPollingRegression(browser) {
  await singleFlightScenario(browser);
  await timeoutBackoffAgeScenario(browser);
}

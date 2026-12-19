import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';
import { governance, seedConversations } from '../tests/e2e/governance.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const FRONTEND_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(FRONTEND_DIR, '..');

const EXPECTED_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const SYNTHETIC_TOKEN = 'synthetic-e2e-token-10001-abcdef';
const SYNTHETIC_MASTER_KEY = 'synthetic-e2e-master-key-10001-0123456789abcdef';

function findFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Failed to allocate loopback port'));
        return;
      }
      const { port } = address;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function resolveSolendBinary() {
  if (process.env.SOLEN_E2E_BIN) {
    return path.resolve(process.env.SOLEN_E2E_BIN);
  }
  const exe = process.platform === 'win32' ? 'solend.exe' : 'solend';
  const targetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(process.env.CARGO_TARGET_DIR)
    : path.join(REPO_ROOT, 'target');
  const candidates = [
    path.join(targetDir, 'debug', exe),
    path.join(targetDir, 'release', exe),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `solend binary not found. Build with \`cargo build -p solen_server --features web-ui --locked\` or set SOLEN_E2E_BIN. Checked: ${candidates.join(', ')}`,
  );
}

function findPlaywrightFallbackExecutable() {
  const localAppData = process.env.LOCALAPPDATA;
  if (process.platform === 'win32' && localAppData) {
    const pwDir = path.join(localAppData, 'ms-playwright');
    if (fs.existsSync(pwDir)) {
      const dirs = fs
        .readdirSync(pwDir)
        .filter((d) => d.startsWith('chromium-'))
        .sort()
        .reverse();
      for (const dir of dirs) {
        for (const rel of ['chrome-win64/chrome.exe', 'chrome-win/chrome.exe']) {
          const full = path.join(pwDir, dir, rel);
          if (fs.existsSync(full)) {
            return full;
          }
        }
      }
    }
  }
  return undefined;
}

async function launchBrowser() {
  try {
    return await chromium.launch({ headless: true });
  } catch (err) {
    const fallback = findPlaywrightFallbackExecutable();
    if (fallback) {
      return await chromium.launch({ headless: true, executablePath: fallback });
    }
    throw err;
  }
}

async function waitForHealthz(baseUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/healthz`, { redirect: 'manual' });
      if (res.status === 200) {
        return;
      }
      lastError = new Error(`/healthz returned HTTP ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/healthz: ${String(lastError)}`);
}

async function assertAxeClean(page, label) {
  const results = await new AxeBuilder({ page }).analyze();
  const severe = results.violations.filter(
    (v) => v.impact === 'serious' || v.impact === 'critical',
  );
  if (severe.length > 0) {
    const summary = severe
      .map(
        (v) =>
          `[${v.impact}] ${v.id}: ${v.help} (${v.nodes.length} nodes)\n    ` +
          v.nodes
            .map((n) => `${n.target.join(' ')} :: ${n.failureSummary ?? ''}`)
            .join('\n    '),
      )
      .join('\n  ');
    throw new Error(`axe-core found Serious/Critical violations on ${label}:\n  ${summary}`);
  }
  return {
    label,
    passes: results.passes.length,
    seriousOrCritical: 0,
    minorOrModerate: results.violations.length,
  };
}

async function assertNoForbiddenCopy(page, label) {
  const text = await page.evaluate(() => document.body.innerText);
  assert.ok(!text.includes('私域'), `${label} must not contain "私域"`);
  assert.ok(!text.toLowerCase().includes('private:'), `${label} must not contain "private:"`);
  assert.ok(!text.includes('长期记忆'), `${label} must not contain "长期记忆"`);
}

async function assertStorageWhitelist(page, label) {
  const state = await page.evaluate(() => ({
    localKeys: Object.keys(window.localStorage),
    localTheme: window.localStorage.getItem('solen.theme'),
    sessionLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  for (const key of state.localKeys) {
    assert.equal(key, 'solen.theme', `${label}: unexpected localStorage key "${key}"`);
  }
  if (state.localTheme !== null) {
    assert.ok(
      state.localTheme === 'light' ||
        state.localTheme === 'dark' ||
        state.localTheme === 'system',
      `${label}: unexpected solen.theme value "${state.localTheme}"`,
    );
  }
  assert.equal(state.sessionLen, 0, `${label}: sessionStorage must remain empty`);
  assert.equal(state.cookie, '', `${label}: cookies must remain empty`);
}

async function run() {
  let child = null;
  let tempDir = null;
  let browser = null;
  const axeReports = [];

  try {
    let baseUrl = process.env.SOLEN_E2E_URL;
    if (!baseUrl) {
      const binPath = resolveSolendBinary();
      const port = await findFreePort();
      baseUrl = `http://127.0.0.1:${port}`;
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'solen-fe-e2e-'));

      const env = {
        ...process.env,
        SOLEN_BIND_HOST: '127.0.0.1',
        SOLEN_PORT: String(port),
        SOLEN_DATA_DIR: tempDir,
        SOLEN_CONTROL_TOKEN: SYNTHETIC_TOKEN,
        SOLEN_MASTER_KEY: SYNTHETIC_MASTER_KEY,
        SOLEN_LOG_LEVEL: 'warn',
      };
      child = spawn(binPath, [], {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stderrBuf = '';
      child.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString();
      });
      child.on('exit', (code) => {
        if (code !== null && code !== 0) {
          console.error(`solend exited early (${code}): ${stderrBuf}`);
        }
      });

      await waitForHealthz(baseUrl);
      assert.equal((await fetch(`${baseUrl}/readyz`)).status, 200);
      seedConversations(tempDir);
    }

    // 1. Verify real HTTP redirect & strict CSP headers from solend
    const redirectRes = await fetch(`${baseUrl}/ui`, { redirect: 'manual' });
    assert.equal(redirectRes.status, 308, '/ui must return 308');
    assert.equal(redirectRes.headers.get('location'), '/ui/');
    assert.equal(redirectRes.headers.get('cache-control'), 'no-store');

    const indexRes = await fetch(`${baseUrl}/ui/`, { redirect: 'manual' });
    assert.equal(indexRes.status, 200, '/ui/ must return 200');
    assert.equal(indexRes.headers.get('content-security-policy'), EXPECTED_CSP);
    assert.equal(indexRes.headers.get('cache-control'), 'no-store');
    assert.equal(indexRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(indexRes.headers.get('referrer-policy'), 'no-referrer');

    browser = await launchBrowser();
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
    });
    const page = await context.newPage();

    const consoleErrors = [];
    const pageErrors = [];
    const cspViolations = [];
    const forbiddenRequests = [];

    await page.addInitScript(() => {
      window.__solenCspViolations = [];
      window.addEventListener('securitypolicyviolation', (event) => {
        window.__solenCspViolations.push({
          directive: event.violatedDirective,
          effectiveDirective: event.effectiveDirective,
          blockedURI: event.blockedURI,
        });
      });
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(String(err));
    });
    page.on('request', (req) => {
      if (req.url().includes('/api/v1/memory/facts')) {
        forbiddenRequests.push(req.url());
      }
    });

    // 2. Load Unlock view under real CSP
    await page.goto(`${baseUrl}/ui/`, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="token-input"]');
    await assertNoForbiddenCopy(page, 'Unlock (Light)');
    await assertStorageWhitelist(page, 'Unlock (Light)');
    axeReports.push(await assertAxeClean(page, 'Unlock (Light)'));

    // Toggle to Dark on Unlock
    await page.click('[data-testid="unlock-theme-toggle"]');
    await page.waitForTimeout(220);
    const unlockDarkTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    assert.equal(unlockDarkTheme, 'dark', 'Unlock toggle must switch to dark');
    await assertStorageWhitelist(page, 'Unlock (Dark)');
    axeReports.push(await assertAxeClean(page, 'Unlock (Dark)'));

    // Toggle back to Light
    await page.click('[data-testid="unlock-theme-toggle"]');
    await page.waitForTimeout(220);

    // 3. Wrong token negative check
    await page.fill('[data-testid="token-input"]', 'wrong-synthetic-token');
    await page.click('[data-testid="unlock-submit-btn"]');
    await page.waitForSelector('[data-testid="unlock-error"]');
    const inputAfterFail = await page.inputValue('[data-testid="token-input"]');
    assert.equal(inputAfterFail, '', 'Token input must clear immediately on submit');

    // 4. Valid token unlock -> Overview
    await page.fill('[data-testid="token-input"]', SYNTHETIC_TOKEN);
    await page.click('[data-testid="unlock-submit-btn"]');
    await page.waitForSelector('[data-testid="overview-view"]');
    await assertNoForbiddenCopy(page, 'Overview (Light)');
    await assertStorageWhitelist(page, 'Overview (Light)');

    // Separate backpressure metrics exist
    assert.equal(await page.locator('[data-testid="metric-dropped-turns"]').count(), 1);
    assert.equal(await page.locator('[data-testid="metric-mailbox-full"]').count(), 1);
    // Exactly 6 nav items in desktop sidebar
    assert.equal(await page.locator('aside nav a').count(), 6);

    axeReports.push(await assertAxeClean(page, 'Overview (Light)'));

    // 5. Reka UI Drawer open + Esc close + focus return
    const triggerBtn = page.locator('[data-testid="open-detail-drawer-btn"]');
    await triggerBtn.click();
    await page.waitForSelector('[data-testid="runtime-detail-drawer"]');
    await page.waitForTimeout(300);
    await assertNoForbiddenCopy(page, 'RuntimeDetailDrawer');
    axeReports.push(await assertAxeClean(page, 'RuntimeDetailDrawer (Light)'));

    await page.keyboard.press('Escape');
    await page.waitForSelector('[data-testid="runtime-detail-drawer"]', { state: 'detached' });

    const focusedTestId = await page.evaluate(() =>
      document.activeElement?.getAttribute('data-testid'),
    );
    assert.equal(
      focusedTestId,
      'open-detail-drawer-btn',
      `Esc on Reka Drawer must return focus to trigger button, got: ${String(focusedTestId)}`,
    );

    // 6. Overview Dark theme + axe-core
    await page.click('[data-testid="theme-toggle-btn"]');
    await page.waitForTimeout(220);
    const overviewDarkTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    assert.equal(overviewDarkTheme, 'dark', 'Overview toggle must switch to dark');
    axeReports.push(await assertAxeClean(page, 'Overview (Dark)'));

    // 7. Responsive overflow check across 1440 / 1024 / 390 / 320
    for (const [width, height] of [
      [1440, 900],
      [1024, 768],
      [390, 844],
      [320, 640],
    ]) {
      await page.setViewportSize({ width, height });
      await page.waitForTimeout(80);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      assert.ok(
        overflow <= 1,
        `Horizontal overflow at ${width}x${height}: scrollWidth - innerWidth = ${overflow}px`,
      );
    }

    // 8. Hash navigation & Lock teardown
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.click('aside nav a[href="#/topology"]');
    await page.getByTestId('topology-view').waitFor();
    if (tempDir) {
      await governance(page, baseUrl, SYNTHETIC_TOKEN, async label => {
        await assertStorageWhitelist(page, label);
        const text = await page.locator('body').innerText();
        assert.ok(!/私域|private:|solen chat|synthetic-summary/i.test(text), label);
        axeReports.push(await assertAxeClean(page, label));
      });
    }
    await page.click('[data-testid="lock-session-btn"]');
    await page.waitForSelector('[data-testid="token-input"]');
    await assertStorageWhitelist(page, 'After Lock');

    const recordedCsp = await page.evaluate(() => window.__solenCspViolations ?? []);
    cspViolations.push(...recordedCsp);

    assert.equal(forbiddenRequests.length, 0, `Forbidden O2 requests: ${forbiddenRequests.join(', ')}`);
    assert.equal(
      cspViolations.length,
      0,
      `CSP violations detected: ${JSON.stringify(cspViolations)}`,
    );
    assert.equal(pageErrors.length, 0, `Page errors detected: ${pageErrors.join(' | ')}`);
    // Filter out expected 401 network log from intentional wrong-token negative test
    const unexpectedConsoleErrors = consoleErrors.filter(
      (msg) => !msg.includes('status of 401'),
    );
    assert.equal(
      unexpectedConsoleErrors.length,
      0,
      `Unexpected console errors: ${unexpectedConsoleErrors.join(' | ')}`,
    );

    console.log('E2E smoke passed (real CSP + Reka focus return + axe-core + responsive):');
    for (const report of axeReports) {
      console.log(
        `  axe [${report.label}]: 0 Serious/Critical (${report.passes} rules passed, ${report.minorOrModerate} minor/moderate)`,
      );
    }
    console.log('  CSP violations: 0 | Page errors: 0 | Forbidden O2 requests: 0');
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    if (child && !child.killed) {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 300));
      if (!child.killed) {
        child.kill('SIGKILL');
      }
    }
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});

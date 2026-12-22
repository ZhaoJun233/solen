import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../../dist');

const common = { service: 'solend', version: '0.1.0', timestamp_unix: 1 };

function validBudget(overrides = {}) {
  return {
    window_utc_day: '2026-12-21',
    daily_limit: 10000,
    used_tokens: 3200,
    reserved_tokens: 500,
    settled_tokens: 2500,
    unresolved_tokens: 200,
    remaining_tokens: 6800,
    active_reserved_attempts: 2,
    unresolved_attempts: 1,
    per_turn_max_tokens: 4096,
    max_output_tokens_per_call: 1024,
    ...overrides,
  };
}

function makeStatus({ rss_kib = null, token_budget = null } = {}) {
  return {
    ...common,
    ready: true,
    components: { storage: true },
    channels: [],
    providers: [
      {
        id: 'primary',
        kind: 'openai_compatible',
        default_model: 'synthetic-model',
        priority: 1,
        supports_vision: false,
        circuit_state: 'unknown',
      },
    ],
    runtime: {
      active_actors: 1,
      channel_count: 0,
      provider_count: 1,
      tool_count: 0,
      reminders_compiled: true,
      reminders_enabled: false,
      backpressure: { mailbox_full: 0, dropped_turns: 0 },
      rss_kib,
      token_budget,
    },
  };
}

function mutatedStatus(mutate) {
  const status = makeStatus({ rss_kib: 20480, token_budget: validBudget() });
  mutate(status);
  return status;
}

function buildCases() {
  const cases = [
    { label: 'null-telemetry', status: makeStatus(), valid: true },
    {
      label: 'non-null-telemetry',
      status: makeStatus({ rss_kib: 20480, token_budget: validBudget() }),
      valid: true,
    },
    {
      label: 'optional-budget-limits-null',
      status: makeStatus({
        rss_kib: 0,
        token_budget: validBudget({
          per_turn_max_tokens: null,
          max_output_tokens_per_call: null,
        }),
      }),
      valid: true,
    },
    {
      label: 'missing-rss_kib',
      status: mutatedStatus((status) => { delete status.runtime.rss_kib; }),
      valid: false,
    },
    {
      label: 'negative-rss_kib',
      status: mutatedStatus((status) => { status.runtime.rss_kib = -1; }),
      valid: false,
    },
    {
      label: 'string-rss_kib',
      status: mutatedStatus((status) => { status.runtime.rss_kib = '20480'; }),
      valid: false,
    },
    {
      label: 'missing-token_budget',
      status: mutatedStatus((status) => { delete status.runtime.token_budget; }),
      valid: false,
    },
    {
      label: 'string-token_budget',
      status: mutatedStatus((status) => { status.runtime.token_budget = 'disabled'; }),
      valid: false,
    },
    {
      label: 'negative-daily_limit',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ daily_limit: -1 });
      }),
      valid: false,
    },
    {
      label: 'missing-per_turn_max_tokens',
      status: mutatedStatus((status) => {
        delete status.runtime.token_budget.per_turn_max_tokens;
      }),
      valid: false,
    },
    {
      label: 'malformed-window_utc_day',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ window_utc_day: '2026/12/21' });
      }),
      valid: false,
    },
    {
      label: 'fractional-used_tokens',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ used_tokens: 1.5 });
      }),
      valid: false,
    },
    {
      label: 'unsafe-daily_limit',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ daily_limit: 9007199254740992 });
      }),
      valid: false,
    },
    {
      label: 'overflow-max_output_tokens_per_call',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ max_output_tokens_per_call: 4294967296 });
      }),
      valid: false,
    },
    {
      label: 'negative-per_turn_max_tokens',
      status: mutatedStatus((status) => {
        status.runtime.token_budget = validBudget({ per_turn_max_tokens: -1 });
      }),
      valid: false,
    },
  ];
  return cases;
}

export async function statusContract(browser) {
  const cases = buildCases();
  let currentStatus = makeStatus();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === '/ui/' || /^\/web\/assets\/[\w.-]+$/.test(url.pathname)) {
      const file = url.pathname === '/ui/' ? 'index.html' : url.pathname.slice(5);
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
    if (url.pathname === '/api/v1/status') {
      res.end(JSON.stringify(currentStatus));
      return;
    }
    if (url.pathname === '/readyz') {
      res.end(JSON.stringify({ status: 'ready', ...common, components: { storage: true } }));
      return;
    }
    res.end(JSON.stringify({ status: 'ok', ...common }));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const results = [];
  try {
    for (const [index, entry] of cases.entries()) {
      currentStatus = entry.status;
      await page.goto(`${base}/ui/?case=${index}`, { waitUntil: 'domcontentloaded' });
      const field = page.getByTestId('token-input');
      await field.waitFor();
      await field.fill('synthetic-example-10001');
      await page.getByTestId('unlock-submit-btn').click();
      if (entry.valid) {
        await page.getByTestId('overview-view').waitFor();
        assert.equal(
          await page.locator('[data-testid="unlock-error"]').count(),
          0,
          `${entry.label}: unexpected unlock error`,
        );
        assert.equal(
          await page.getByTestId('token-input').count(),
          0,
          `${entry.label}: valid status must unlock`,
        );
      } else {
        const error = page.getByTestId('unlock-error');
        await error.waitFor();
        assert.match(
          await error.innerText(),
          /服务端返回格式异常/,
          `${entry.label}: missing contract error message`,
        );
        assert.equal(
          await page.getByTestId('overview-view').count(),
          0,
          `${entry.label}: invalid status must not unlock`,
        );
      }
      results.push({ label: entry.label, valid: entry.valid });
    }
    const validCount = results.filter((item) => item.valid).length;
    console.log(
      `Status contract cases: ${results.length} (${validCount} valid unlocks, ${results.length - validCount} rejected)`,
    );
  } finally {
    await context.close().catch(() => {});
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

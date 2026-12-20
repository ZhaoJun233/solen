import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const official = 'OfFiCiAl:group:10001';
const pacing = { debounce_ms: 400, debounce_max_messages: 3, interjection_enabled: false, interjection_probability: 12, interjection_cooldown_secs: 40 };

export function seedConversations(tempDir) {
  // Only the disposable database initialized by this test's solend is eligible.
  execFileSync(process.platform === 'win32' ? 'python' : 'python3', ['-c', `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.executemany('INSERT INTO conversations(conversation_key,channel_kind,title_masked,pacing_json,last_active_unix) VALUES(?,?,?,?,?)', [
        ('group:10001','qq_private','Example A',sys.argv[2],1797642000),
        ('group:10002','qq_private','Example B',None,1797642000),
        ('feishu:10001','feishu','Example C','{"future":1}',1797641700),
        (sys.argv[3],'qq_official','Example D',None,1797641400)])
    db.execute("INSERT INTO conversation_summaries VALUES('group:10001','synthetic-summary',42,1797642000)")
    db.execute("INSERT INTO scheduled_jobs VALUES('sample-01','group:10001','synthetic-author','once',NULL,2051222400,'synthetic-payload',1,NULL,1700000000,1700000000)")
    db.execute("INSERT INTO access_rules VALUES(?, '10001', 'member', 0, ?, 100)", (sys.argv[3], '["fetch_doc"]'))
`, path.join(tempDir, 'solen.db'), JSON.stringify(pacing), official], { encoding: 'utf8' });
}

export async function governance(page, baseUrl, token, audit) {
  const btn = name => page.getByRole('button', { name, exact: true });
  const settings = page.getByTestId('conversation-settings');
  const row = name => page.locator('.solen-list-card').filter({ hasText: name });
  const details = name => settings.getByRole('heading').filter({ hasText: name }).waitFor();
  const route = name => page.locator(`aside nav a[href="#/${name}"]`).click();
  const theme = () => page.getByTestId('theme-toggle-btn').click();
  const widths = async (name, columns = false) => {
    for (const [width, height, count] of [[1440,900,3],[1024,768,2],[390,844,1],[320,640,1]]) {
      await page.setViewportSize({ width, height });
      if (columns) assert.equal(await page.locator('article').first().evaluate(el => getComputedStyle(el.parentElement).gridTemplateColumns.split(' ').length), count);
      if (name === 'detail' && width === 390) await row('Example A').click();
      if (name === 'detail') await settings.waitFor();
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, `${name} overflow ${width}`);
      if (process.env.SOLEN_CAPTURE_DIR && [320,1440].includes(width)) {
        await page.screenshot({ path: path.join(process.env.SOLEN_CAPTURE_DIR, `${name}-${width}.png`) });
      }
    }
    if (name === 'detail') await btn('返回对话列表').click();
    await page.setViewportSize({ width: 1440, height: 900 });
  };
  await page.getByTestId('topology-view').waitFor();
  for (const channel of ['OneBot','飞书','QQ 官方']) await page.getByText(`${channel} · 隔离`, { exact: true }).waitFor();
  assert.equal(await page.getByText('就绪探针 · 未知').count(), 3);
  await audit('Topology real dark');
  await page.route('**/api/v1/status', async route => {
    const response = await route.fetch();
    const data = await response.json();
    data.providers = ['closed','open','half_open','unknown'].map((circuit_state, priority) => ({
      circuit_state, priority, id: `Example ${priority}`, default_model: 'model'.repeat(16), kind: 'gemini', supports_vision: true,
    }));
    await route.fulfill({ response, json: data });
  });
  await btn('刷新').click();
  await page.getByText('Example 3', { exact: true }).waitFor();
  for (const text of ['正常','已暂停','恢复中','未知']) await page.getByText(`熔断器 · ${text}`).waitFor();
  await audit('Topology four-state fixture dark');
  await theme();
  await audit('Topology four-state fixture light');
  await widths('topology', true);
  await page.unroute('**/api/v1/status');
  await route('conversations');
  await details('Example A');
  assert.equal(await btn('返回对话列表').isVisible(), false);
  await audit('Conversations light');
  await widths('list');
  await widths('detail');
  await theme();
  await audit('Conversations dark');
  const limit = page.getByRole('spinbutton', { name: '每页' });
  await limit.fill('1');
  await limit.press('Tab');
  await page.getByText('第 1 页 · 1 项').waitFor();
  await btn('下一页').click();
  await details('Example B');
  await btn('OneBot').click();
  await details('Example A');
  await page.getByLabel('消息合并等待时间').fill('800');
  const patch = page.waitForResponse(r => r.request().method() === 'PATCH');
  await btn('保存更改').click();
  const response = await patch;
  assert.equal(response.status(), 200);
  assert.deepEqual(response.request().postDataJSON(), { pacing: { ...pacing, debounce_ms: 800 } });
  await page.getByText('设置已保存').waitFor();
  await page.getByText('#42').waitFor();
  const open = btn('清除滚动摘要');
  await open.click();
  const dialog = page.getByRole('dialog');
  await dialog.getByText('清除滚动摘要', { exact: true }).first().waitFor();
  assert.ok((await dialog.innerText()).includes('会取消在途摘要生成并清除冷却，不会删除聊天消息或长期记忆，近期历史仍可用于对话'));
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press('Tab');
    assert.ok(await dialog.evaluate(el => el.contains(document.activeElement)));
  }
  await audit('Clear confirmation dark');
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  assert.ok(await open.evaluate(el => el === document.activeElement));
  await theme();
  await open.click();
  await audit('Clear confirmation light');
  const post = page.waitForResponse(r => r.url().endsWith('/clear-context'));
  await dialog.getByRole('button', { name: '清除滚动摘要' }).click();
  assert.deepEqual((await post).request().postDataJSON(), {});
  assert.equal((await post).status(), 200);
  await page.getByText('未生成').waitFor();
  await btn('飞书').click();
  await details('Example C');
  await page.getByText(/未知结构字段/).waitFor();
  await page.getByLabel('角色设定').fill('Example');
  const nonPacing = page.waitForResponse(r => r.request().method() === 'PATCH');
  await btn('保存更改').click();
  assert.deepEqual((await nonPacing).request().postDataJSON(), { persona_id: 'Example' });
  await page.getByText('设置已保存').waitFor();
  await page.getByText(/未知结构字段/).waitFor();
  assert.equal(await page.getByLabel('消息合并等待时间').count(), 0);
  const reset = page.waitForResponse(r => r.request().method() === 'PATCH');
  await btn('重置节奏').click();
  assert.deepEqual((await reset).request().postDataJSON(), { pacing: null });
  await page.getByText('节奏已重置').waitFor();
  await btn('QQ 官方').click();
  await details('Example D');
  assert.ok(await page.getByRole('combobox', { name: '主动插话' }).isDisabled());
  assert.ok(!(await page.locator('body').innerText()).includes(official));
  assert.equal(new URL(page.url()).hash, '#/conversations');
  await page.getByLabel('静音筛选').selectOption('muted');
  await page.getByText(/暂无匹配对话/).waitFor();
  await audit('Conversations empty light');
  const headers = { Authorization: `Bearer ${token}` };
  for (const [suffix, body, status] of [['?cursor_last_active_unix=100',null,400],['/group%3A10001',{},400],
    [`/${encodeURIComponent(official)}`,{ pacing: { interjection_enabled: true } },403]]) {
    const result = await page.request.fetch(`${baseUrl}/api/v1/conversations${suffix}`, { headers, method: body ? 'PATCH' : 'GET', data: body ?? undefined });
    assert.equal(result.status(), status);
  }
  console.log('F2 real positive scenarios: 9 (topology, list/detail, same-second page, channel reset, PATCH, clear, damaged pacing preservation, pacing reset, muted empty) | API negatives: 3 | mock: 1 four-state provider set | dialog Esc focus returned');
}

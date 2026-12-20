import assert from 'node:assert/strict';
import path from 'node:path';

export async function preview(page, name) {
  if (!process.env.SOLEN_PREVIEW_DIR) return;
  assert.deepEqual(page.viewportSize(), { width: 1440, height: 900 });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: path.join(process.env.SOLEN_PREVIEW_DIR, `${name}.png`), animations: 'disabled' });
}

export async function matrix(page, label, audit, toggle = 'theme-toggle-btn') {
  for (let i = 0; i < 2; i++) {
    const theme = await page.evaluate(() => document.documentElement.dataset.theme);
    for (const [width, height] of [[1440,900],[1024,768],[390,844],[320,640]]) {
      await page.setViewportSize({ width, height });
      const name = `${label} ${theme} ${width}`;
      const overflow = await page.evaluate(() => [document.documentElement, document.querySelector('main')]
        .some(el => el && el.scrollWidth > el.clientWidth));
      assert.equal(overflow, false, name);
      await audit(name);
      if (process.env.SOLEN_CAPTURE_DIR && theme === 'light' && [320,1440].includes(width)) {
        await page.screenshot({ path: path.join(process.env.SOLEN_CAPTURE_DIR, `${label}-${width}.png`), fullPage: true });
      }
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByTestId(toggle).click();
    await page.waitForFunction(previous => document.documentElement.dataset.theme !== previous, theme);
  }
}

export async function administration(page, base, token, audit) {
  const btn = name => page.getByRole('button', { name, exact: true });
  const go = name => page.locator(`aside nav a[href="#/${name}"]`).click();
  const theme = () => page.getByTestId('theme-toggle-btn').click();
  const dialog = page.getByRole('dialog');
  const positive = [], negative = [];
  async function action(method, suffix, click, status = 200) {
    const pending = page.waitForResponse(r => r.request().method() === method && new URL(r.url()).pathname === `/api/v1/${suffix}`);
    await click();
    const result = await pending;
    assert.equal(result.status(), status, suffix);
    (status === 200 ? positive : negative).push(suffix);
    return result;
  }
  async function confirm(button, method, suffix, status = 200) {
    await button.click();
    await dialog.waitFor();
    for (let n = 0; n < 3; n++) {
      await page.keyboard.press('Tab');
      assert.ok(await dialog.evaluate(el => el.contains(document.activeElement)));
    }
    await audit(`Confirm ${suffix}`);
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'detached' });
    await page.waitForFunction(el => el === document.activeElement, await button.elementHandle());
    await button.click();
    return action(method, suffix, () => dialog.getByRole('button', { name: /^确认/ }).click(), status);
  }
  await theme();
  await go('topology');
  await page.getByTestId('topology-view').waitFor();
  await page.getByText('example-primary', { exact: false }).first().waitFor();
  await matrix(page, 'Topology', audit);
  await preview(page, 'topology-light');
  await go('conversations');
  await page.getByTestId('conversation-settings').getByText('#42').waitFor();
  await matrix(page, 'Conversations', audit);
  await preview(page, 'conversations-light');
  await action('GET','access-rules', () => go('access-rules'));
  await btn('编辑').click();
  for (const key of ['作用域','主体']) assert.ok(await page.getByLabel(key, { exact: true }).evaluate(el => el.readOnly));
  assert.equal(await page.getByLabel('角色').locator('option').count(), 2);
  assert.ok(await page.getByRole('checkbox').isDisabled());
  await btn('移除 fetch_doc').waitFor();
  await matrix(page, 'Access', audit);
  await btn('新建规则').click();
  const scope = page.getByLabel('作用域', { exact: true });
  await scope.fill('*');
  assert.ok(await page.getByRole('checkbox').isDisabled());
  await scope.fill('group:Example');
  await page.getByLabel('主体', { exact: true }).fill('Example');
  await page.getByLabel('角色').selectOption('admin');
  await action('PUT', 'access-rules', () => btn('保存规则').click());
  await page.getByText('规则已保存').waitFor();
  await btn('OneBot').click();
  await btn('编辑').click();
  await page.getByLabel('角色').selectOption('member');
  const saved = await action('PUT', 'access-rules', () => btn('保存规则').click());
  assert.equal(saved.request().postDataJSON().scope_key, 'group:Example');
  await page.getByText('规则已保存').waitFor();
  await btn('OneBot').click();
  await confirm(btn('删除规则'), 'DELETE', 'access-rules');
  await page.getByText('规则已删除').waitFor();
  const metadata = await action('GET', 'reminders', () => go('tools'));
  assert.doesNotMatch(await metadata.text(), /payload_text|created_by|synthetic-payload|synthetic-author/);
  await page.getByText(/单次提醒 · sample-01/).waitFor();
  await matrix(page, 'Tools', audit);
  const removed = await confirm(btn('移除'), 'PUT', 'access-rules');
  assert.deepEqual(removed.request().postDataJSON().allowed_tools, []);
  assert.equal(removed.request().postDataJSON().scope_key, 'OfFiCiAl:group:10001');
  await confirm(btn('删除提醒'), 'DELETE', 'reminders');
  await page.getByText('此对话暂无提醒').waitFor();
  const choose = i => page.getByLabel('提醒对话').selectOption(String(i));
  await action('GET', 'reminders', () => choose(3), 403);
  await page.getByText(/QQ 官方通道禁止读取/).waitFor();
  const reload = () => btn('重新加载工具').click();
  await action('POST','tools/reload-mcp',reload);
  await page.getByText('上次成功加载').waitFor();
  const limited = await action('POST','tools/reload-mcp',reload,429);
  assert.ok(Number(limited.headers()['retry-after']) > 0);
  assert.ok(await page.getByRole('button', { name: /秒后重试/ }).isDisabled());
  const inject = (pattern, status, code) => page.route(pattern, route => route.fulfill({ status, json: { error: { kind: 'internal', code, message: 'synthetic' } } }), { times: 1 });
  for (const [code, text] of [['duplicate_tool_name',/工具名称重复/],['reload_in_progress',/已有重载正在进行/]]) {
    await inject('**/tools/reload-mcp',409,code);
    await reload();
    await page.getByText(text).waitFor();
  }
  await inject('**/reminders?*',501,'feature_disabled');
  await choose(0);
  await page.getByText(/定时提醒未编译/).waitFor();
  await action('GET','secrets', () => go('vault'));
  await page.getByText('operator', { exact: true }).waitFor();
  await matrix(page, 'Vault', audit);
  const password = page.locator('input[type=password]');
  const save = () => btn('保存密钥').click();
  for (const mode of ['cancel','unmount','lock']) {
    await password.fill('synthetic-draft');
    const field = await password.elementHandle();
    if (mode === 'cancel') await btn('取消').click();
    if (mode === 'unmount') { await go('tools'); await page.getByTestId('tools-view').waitFor(); }
    if (mode === 'lock') { await page.getByTestId('lock-session-btn').click(); await page.getByTestId('token-input').waitFor(); }
    assert.equal(await field.evaluate(el => el.value.length), 0, mode);
    if (mode === 'unmount') await go('vault');
    if (mode === 'lock') {
      await page.getByTestId('token-input').fill(token);
      await page.getByTestId('unlock-submit-btn').click();
    }
    await page.getByTestId('vault-view').waitFor();
    await page.getByText('operator', { exact: true }).waitFor();
  }
  await password.evaluate(el => {
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', 'synthetic\nvalue');
    el.dispatchEvent(new ClipboardEvent('paste', { clipboardData, cancelable: true }));
  });
  await page.getByText(/密钥不能包含换行符/).waitFor();
  assert.equal(await password.inputValue(), '');
  await page.getByLabel('密钥名称').fill('example');
  await password.fill('synthetic-value');
  await action('PUT', 'secrets/example', save);
  assert.equal(await password.inputValue(), '');
  const example = page.locator('.solen-subtle').filter({ hasText: 'example' });
  await confirm(example.getByRole('button', { name: '删除密钥' }), 'DELETE','secrets/example');
  await page.getByText('密钥已删除').waitFor();
  await btn('更新').click();
  await password.fill('synthetic-rotated-10001-abcdef');
  await action('PUT','secrets/operator',save);
  await page.getByText(/重启前旧令牌/).waitFor();
  await confirm(btn('删除密钥'), 'DELETE','secrets/operator',403);
  await page.getByText(/当前控制令牌受保护/).waitFor();
  for (const [code, text] of [['temporarily_unavailable',/控制面暂时不可用/],['service_shutting_down',/服务正在优雅停机/],['control_auth_unconfigured',/尚未配置控制面/]]) {
    await inject('**/secrets/example',503,code);
    await page.getByLabel('密钥名称').fill('example');
    await password.fill('synthetic-value');
    await save();
    await page.getByText(text).waitFor();
    if (code !== 'control_auth_unconfigured') assert.equal(await password.inputValue(), '');
  }
  await page.getByTestId('token-input').fill(token);
  await page.getByTestId('unlock-submit-btn').click();
  await page.getByTestId('vault-view').waitFor();
  await theme();
  const headers = { Authorization: `Bearer ${token}` };
  for (const [scope_key, role, direct_allowlisted, status] of [['OffICIAL:group:10001','admin',false,403],['*','member',true,403]]) {
    const response = await page.request.put(`${base}/api/v1/access-rules`, { headers, data: { scope_key, role, direct_allowlisted, principal_id: '*', allowed_tools: [] } });
    assert.equal(response.status(), status);
    negative.push('access-rules');
  }
  console.log(`F3 real API positive: ${positive.length} | negative: ${negative.length} | bootstrap: 1 positive + 1 negative | injected: 6 (409 x2, 501, 503 x3) | 5 dialog Esc returns`);
}

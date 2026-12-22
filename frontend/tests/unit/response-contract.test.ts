import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
import { exportOpenApiSpec } from '../../src/api/client';
import type { StatusResponse } from '../../src/api/types';
import { validateClearContextResponse, validateOpenApiDocument } from '../../src/api/validators';
import OverviewView from '../../src/views/OverviewView.vue';

const validDocument = {
  openapi: '3.1.0',
  info: { title: 'Synthetic API', version: '0.1.0' },
  paths: { '/healthz': { get: {} } },
  components: { responses: {} },
  extra: { preserved: true },
};

const SAMPLE_STATUS: StatusResponse = {
  service: 'solend',
  version: '0.1.0',
  timestamp_unix: 1_766_140_000,
  ready: true,
  components: { storage: true },
  runtime: {
    active_actors: 1,
    channel_count: 0,
    provider_count: 0,
    tool_count: 0,
    reminders_compiled: true,
    reminders_enabled: true,
    backpressure: { dropped_turns: 0, mailbox_full: 0 },
    rss_kib: null,
    token_budget: null,
  },
  channels: [],
  providers: [],
};

function stubDownloads() {
  const clicked: Array<{ href: string; download: string; rel: string }> = [];
  const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:synthetic');
  const revokeObjectURL = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    clicked.push({ href: this.href, download: this.download, rel: this.rel });
  });
  return { clicked, createObjectURL, revokeObjectURL, click };
}

function jsonResponse(body: unknown, contentType = 'application/json', status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': contentType },
  });
}

describe('OpenAPI export contract and write response validation (B-04a)', () => {
  beforeEach(() => {
    lockSession();
    setSessionToken('synthetic-token-10001');
  });

  afterEach(() => {
    lockSession();
    vi.restoreAllMocks();
  });

  it('preserves the document after strict validation', () => {
    expect(validateOpenApiDocument(validDocument)).toBe(validDocument);
    for (const invalid of [null, [], 'x', {}, { ...validDocument, openapi: '3.0.0' }]) {
      expect(() => validateOpenApiDocument(invalid), JSON.stringify(invalid)).toThrow(/OpenAPI 文档/);
    }
  });

  it('exports a valid document with charset content type through one Blob download', async () => {
    const env = stubDownloads();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(validDocument, 'application/json; charset=utf-8'),
    );
    const result = await exportOpenApiSpec();
    expect(result.filename).toBe('solen-openapi.json');
    expect(result.bytes).toBeGreaterThan(0);
    expect(env.createObjectURL).toHaveBeenCalledOnce();
    expect(env.clicked).toEqual([{ href: 'blob:synthetic', download: 'solen-openapi.json', rel: 'noopener' }]);
    expect(env.revokeObjectURL).toHaveBeenCalledWith('blob:synthetic');
  });

  it.each([
    ['empty object', {}],
    ['missing openapi', { info: validDocument.info, paths: validDocument.paths, components: validDocument.components }],
    ['missing info', { openapi: '3.1.0', paths: validDocument.paths, components: validDocument.components }],
    ['missing paths', { openapi: '3.1.0', info: validDocument.info, components: validDocument.components }],
    ['missing components', { openapi: '3.1.0', info: validDocument.info, paths: validDocument.paths }],
    ['wrong version', { ...validDocument, openapi: '3.0.0' }],
    ['wrong info type', { ...validDocument, info: [] }],
    ['wrong paths type', { ...validDocument, paths: 'none' }],
    ['wrong components type', { ...validDocument, components: null }],
    ['empty info', { ...validDocument, info: {} }],
    ['empty paths', { ...validDocument, paths: {} }],
    ['empty components', { ...validDocument, components: {} }],
  ])('rejects %s without creating a Blob or downloading', async (_label, document) => {
    const env = stubDownloads();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(document));
    await expect(exportOpenApiSpec()).rejects.toMatchObject({
      status: 502,
      code: 'invalid_response_contract',
    });
    expect(env.createObjectURL).not.toHaveBeenCalled();
    expect(env.click).not.toHaveBeenCalled();
  });

  it('rejects a non-contract media type before validating the document', async () => {
    const env = stubDownloads();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(validDocument, 'application/json-seq'),
    );
    await expect(exportOpenApiSpec()).rejects.toMatchObject({
      status: 200,
      code: 'unexpected_content_type',
    });
    expect(env.createObjectURL).not.toHaveBeenCalled();
    expect(env.click).not.toHaveBeenCalled();
  });

  it('clears a previous export success notice before a failing re-export', async () => {
    const env = stubDownloads();
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(validDocument))
      .mockResolvedValueOnce(jsonResponse({}));
    const wrapper = mount(OverviewView, {
      props: {
        status: SAMPLE_STATUS,
        ready: {
          status: 'ready',
          service: 'solend',
          version: '0.1.0',
          timestamp_unix: 1_766_140_000,
          components: { storage: true },
        },
        health: { status: 'ok', service: 'solend', version: '0.1.0', timestamp_unix: 1_766_140_000 },
        loading: false,
        error: null,
        lastSuccessAt: Date.now(),
      },
    });
    try {
      const button = wrapper.get('[data-testid="export-openapi-btn"]');
      await button.trigger('click');
      await flushPromises();
      expect(wrapper.text()).toContain('已导出 solen-openapi.json');
      expect(wrapper.find('[role="alert"]').exists()).toBe(false);

      await button.trigger('click');
      await flushPromises();
      expect(wrapper.text()).not.toContain('已导出 solen-openapi');
      expect(wrapper.get('[role="alert"]').text()).toContain('OpenAPI 文档');
      expect(env.createObjectURL).toHaveBeenCalledTimes(1);
      expect(env.click).toHaveBeenCalledTimes(1);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    } finally {
      wrapper.unmount();
    }
  });

  it('requires clear-context to confirm cleared=true', () => {
    expect(validateClearContextResponse({ cleared: true, conversation_key: 'group:10001' })).toEqual({
      cleared: true,
      conversation_key: 'group:10001',
    });
    for (const raw of [
      { cleared: false, conversation_key: 'group:10001' },
      { cleared: true },
      { conversation_key: 'group:10001' },
      {},
      null,
      [],
    ]) {
      expect(() => validateClearContextResponse(raw), JSON.stringify(raw)).toThrow(/clear-context/);
    }
  });
});

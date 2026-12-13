// Client ID metadata documents: which URLs count, what a document must say, and how madAuth fetches them (no
// redirects, no private addresses, limited size and time, cached). Described in "Chat apps and other third-party
// clients" in docs/server.md; update the doc when changing these rules.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CHATGPT_DOC, CHATGPT_ID, CLAUDE_CODE_DOC, CLAUDE_CODE_ID } from './test/third-party.js';
import { ClientMetadataDocuments, MAX_DOCUMENT_BYTES, clientIdUrlProblem, isSpecialUseAddress, parseClientMetadata, parseThirdPartyClients } from './third-party-clients.js';

const HOSTS = ['claude.ai', 'chatgpt.com'];

afterEach(() => {
  vi.useRealTimers();
});

describe('client ID URLs', () => {
  it('TP1: only https URLs in canonical form on an allowed host, with a path and nothing else', () => {
    expect(clientIdUrlProblem(CHATGPT_ID, HOSTS)).toBeNull();
    expect(clientIdUrlProblem(CLAUDE_CODE_ID, HOSTS)).toBeNull();
    for (const bad of [
      'http://chatgpt.com/oauth/client.json',
      'https://chatgpt.com/',
      'https://chatgpt.com',
      'https://evil.chatgpt.com/oauth/client.json',
      'https://chatgpt.com.evil.com/oauth/client.json',
      'https://chatgpt.com:443/oauth/client.json',
      'https://chatgpt.com:8443/oauth/client.json',
      'https://user@chatgpt.com/oauth/client.json',
      'https://chatgpt.com/oauth/client.json?x=1',
      'https://chatgpt.com/oauth/client.json#x',
      'https://chatgpt.com/a/../oauth/client.json',
      'https://ChatGPT.com/oauth/client.json',
      `https://chatgpt.com/${'a'.repeat(600)}`,
    ]) {
      expect(clientIdUrlProblem(bad, HOSTS), bad).not.toBeNull();
    }
  });

  it('TP2: special-use addresses are refused, public ones are not', () => {
    for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '224.0.0.1', 'not an ip']) {
      expect(isSpecialUseAddress(address), address).toBe(true);
    }
    for (const address of ['104.18.32.47', '2606:4700::6812:202f', '::ffff:104.18.32.47']) expect(isSpecialUseAddress(address), address).toBe(false);
  });
});

describe('metadata documents', () => {
  it('TP3: ChatGPT’s and Claude Code’s documents are taken as public clients', () => {
    expect(parseClientMetadata(CHATGPT_ID, CHATGPT_DOC)).toEqual({
      clientId: CHATGPT_ID,
      name: 'ChatGPT',
      redirectUris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
      logoUri: 'https://persistent.oaistatic.com/sonic/misc/openai-logo.png',
      clientUri: 'https://chatgpt.com/',
    });
    expect(parseClientMetadata(CLAUDE_CODE_ID, CLAUDE_CODE_DOC)).toMatchObject({ name: 'Claude Code', redirectUris: ['http://localhost/callback', 'http://127.0.0.1/callback'] });
    // Without a name, the host; without any method, none (section 5 of the draft).
    expect(parseClientMetadata(CHATGPT_ID, { client_id: CHATGPT_ID, redirect_uris: ['https://chatgpt.com/cb'] })).toMatchObject({ name: 'chatgpt.com', logoUri: null });
  });

  it('TP4: a document that is not the client’s, has a secret or doesn’t allow public clients is refused', () => {
    const base = { client_id: CHATGPT_ID, redirect_uris: ['https://chatgpt.com/cb'] };
    for (const doc of [
      null,
      [],
      { ...base, client_id: 'https://chatgpt.com/other.json' },
      { ...base, client_secret: 'x' },
      { ...base, token_endpoint_auth_method: 'private_key_jwt' },
      { ...base, token_endpoint_auth_methods_supported: ['private_key_jwt'] },
      { ...base, token_endpoint_auth_methods_supported: ['none', 'client_secret_basic'] },
      { ...base, token_endpoint_auth_method: 'client_secret_post' },
      { ...base, jwks: { keys: [] }, jwks_uri: 'https://chatgpt.com/jwks' },
      { ...base, redirect_uris: [] },
      { ...base, redirect_uris: ['javascript:alert(1)'] },
      { ...base, redirect_uris: ['http://chatgpt.com/cb'] },
      { ...base, redirect_uris: ['https://chatgpt.com/cb#x'] },
    ]) {
      expect(parseClientMetadata(CHATGPT_ID, doc), JSON.stringify(doc)).toHaveProperty('reason');
    }
  });

  it('TP5: a name loses control characters and is cut to 100 characters', () => {
    const doc = { client_id: CHATGPT_ID, redirect_uris: ['https://chatgpt.com/cb'], client_name: `Chat‮GPT\n${'x'.repeat(200)}` };
    const parsed = parseClientMetadata(CHATGPT_ID, doc) as { name: string };
    expect(parsed.name.startsWith('ChatGPT')).toBe(true);
    expect(parsed.name).toHaveLength(100);
  });
});

/** A host that publishes `answer` for every document, and records what was asked. */
function docServer(answer: (url: string) => Response | Promise<Response>) {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: String(input), init });
    return answer(String(input));
  }) as typeof globalThis.fetch;
  return { fetch, calls };
}

const PUBLIC = async () => ['104.18.32.47'];

describe('fetching documents', () => {
  it('TP6: fetches with Accept JSON, without following redirects, and keeps the document for its max-age', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const server = docServer(() => Response.json(CHATGPT_DOC, { headers: { 'Cache-Control': 'max-age=600' } }));
    const documents = new ClientMetadataDocuments(server.fetch, PUBLIC);
    expect(await documents.get(CHATGPT_ID)).toMatchObject({ metadata: { name: 'ChatGPT' } });
    expect(server.calls[0].init).toMatchObject({ redirect: 'manual' });
    expect(new Headers(server.calls[0].init.headers).get('accept')).toBe('application/json');
    await documents.get(CHATGPT_ID);
    expect(server.calls).toHaveLength(1);
    vi.setSystemTime(Date.now() + 601_000);
    await documents.get(CHATGPT_ID);
    expect(server.calls).toHaveLength(2);
  });

  it('TP7: a redirect, an error, a document too large or not JSON is refused, and not fetched again for a minute', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const answers: (() => Response)[] = [
      () => new Response(null, { status: 302, headers: { Location: 'https://evil.example.com/doc.json' } }),
      () => new Response('nope', { status: 404 }),
      () => new Response(JSON.stringify({ ...CHATGPT_DOC, padding: 'x'.repeat(MAX_DOCUMENT_BYTES) })),
      () => new Response('<html>'),
    ];
    for (const answer of answers) {
      const server = docServer(answer);
      const documents = new ClientMetadataDocuments(server.fetch, PUBLIC);
      expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
      expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
      expect(server.calls).toHaveLength(1);
      vi.setSystemTime(Date.now() + 61_000);
      expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
      expect(server.calls).toHaveLength(2);
    }
  });

  it('TP8: a host that resolves to a private address is never fetched', async () => {
    const server = docServer(() => Response.json(CHATGPT_DOC));
    for (const addresses of [['10.0.0.5'], ['104.18.32.47', '127.0.0.1'], []]) {
      const documents = new ClientMetadataDocuments(server.fetch, async () => addresses);
      expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
    }
    expect(server.calls).toHaveLength(0);
  });

  it('TP9: a document fetched before stays when the host fails for a while, but not after it changed for the worse', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    let answer = () => Response.json(CHATGPT_DOC, { headers: { 'Cache-Control': 'max-age=300' } });
    const documents = new ClientMetadataDocuments(docServer(() => answer()).fetch, PUBLIC);
    await documents.get(CHATGPT_ID);
    vi.setSystemTime(Date.now() + 301_000);
    answer = () => new Response('down', { status: 503 });
    expect(await documents.get(CHATGPT_ID)).toHaveProperty('metadata');
    answer = () => Response.json({ ...CHATGPT_DOC, client_secret: 'x' });
    expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
    answer = () => new Response('down', { status: 503 });
    expect(await documents.get(CHATGPT_ID)).toHaveProperty('reason');
  });

  it('TP11: a body that fails to arrive (the timeout) is a transient failure: the document fetched before stays', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    let answer = () => Response.json(CHATGPT_DOC, { headers: { 'Cache-Control': 'max-age=300' } });
    const server = docServer(() => answer());
    const documents = new ClientMetadataDocuments(server.fetch, PUBLIC);
    await documents.get(CHATGPT_ID);
    vi.setSystemTime(Date.now() + 301_000);
    const stalled = () => new Response(new ReadableStream({ pull: (controller) => controller.error(new Error('The operation was aborted due to timeout')) }));
    answer = stalled;
    expect(await documents.get(CHATGPT_ID)).toHaveProperty('metadata');
    const fresh = new ClientMetadataDocuments(docServer(stalled).fetch, PUBLIC);
    expect(await fresh.get(CHATGPT_ID)).toEqual({ reason: expect.stringContaining('could not be read') });
  });
});

describe('the setting', () => {
  const scopes = { scopes: [{ name: 'matches:read', description: 'Read your matches', role: null, endpoints: [] }], complete: true };
  const ok = { hosts: HOSTS, resources: ['https://projectmatch.io/mcp'], scopes: ['openid', 'offline_access', 'matches:read', 'email'], consentUrl: '/connect' };

  it('TP10: takes allowed hosts, resources, the app’s scopes and a consent page; openid and offline_access go without saying', () => {
    expect(parseThirdPartyClients(ok, [], scopes)).toEqual({ ...ok, scopes: ['matches:read', 'email'] });
    for (const bad of [
      { ...ok, hosts: [] },
      { ...ok, hosts: ['https://claude.ai'] },
      { ...ok, hosts: ['Claude.AI'] },
      { ...ok, hosts: ['127.0.0.1'] },
      { ...ok, resources: [] },
      { ...ok, resources: ['http://projectmatch.io/mcp'] },
      { ...ok, resources: ['https://projectmatch.io/mcp#x'] },
      { ...ok, scopes: ['madauth:claims:read'] },
      { ...ok, scopes: ['orders:read'] },
      { ...ok, consentUrl: 'https://evil.example.com/connect' },
      { ...ok, consentUrl: '//evil.example.com' },
      'yes',
    ]) {
      expect(parseThirdPartyClients(bad, [], scopes), JSON.stringify(bad)).toHaveProperty('error');
    }
    expect(parseThirdPartyClients({ ...ok, scopes: ['orders:read'] }, [], { scopes: [], complete: false })).toMatchObject({ unavailable: true });
  });
});

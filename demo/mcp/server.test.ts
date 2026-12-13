// @vitest-environment node
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { MAX_NOTES, MemoryNotes } from './notes.js';
import { mcpHandler } from './server.js';

const ISSUER = 'https://madauth.example';
const RESOURCE = `${ISSUER}/demo/mcp`;
const METADATA = `${ISSUER}/.well-known/oauth-protected-resource/demo/mcp`;

let sign: (claims: Record<string, unknown>, opts?: { typ?: string; aud?: string; exp?: string }) => Promise<string>;
let keys: ReturnType<typeof createLocalJWKSet>;

beforeAll(async () => {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(publicKey)), kid: 'k1', alg: 'ES256' }] });
  sign = (claims, opts = {}) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', kid: 'k1', typ: opts.typ ?? 'at+jwt' })
      .setIssuer(ISSUER)
      .setAudience(opts.aud ?? RESOURCE)
      .setIssuedAt()
      .setExpirationTime(opts.exp ?? '15m')
      .sign(privateKey);
});

function setup(userinfoStatus = 200) {
  const userinfo: string[] = [];
  const fetcher = (async (url: string, init?: RequestInit) => {
    userinfo.push(`${url} ${new Headers(init?.headers).get('authorization')}`);
    return Response.json({ sub: 'u1', name: 'Grace Hopper', email: 'grace@example.com' }, { status: userinfoStatus });
  }) as typeof fetch;
  const handler = mcpHandler({ issuer: ISSUER, resource: RESOURCE, notes: new MemoryNotes(), keys, fetch: fetcher });
  let id = 0;
  const rpc = async (token: string | null, method: string, params: Record<string, unknown> = {}) => {
    const res = await handler(
      new Request(RESOURCE, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'Mcp-Protocol-Version': '2025-06-18',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      }),
    );
    return { res, body: res.status === 200 ? await res.json() : null };
  };
  const call = async (token: string, name: string, args: Record<string, unknown> = {}) => (await rpc(token, 'tools/call', { name, arguments: args })).body.result;
  return { handler, rpc, call, userinfo };
}

const tokenFor = (sub: string, scope: string) => sign({ sub, scope, client_id: 'https://chatgpt.com/oauth/client.json' });

describe('the demo MCP server', () => {
  it('M1: serves its protected resource metadata, naming madAuth', async () => {
    const res = await setup().handler(new Request(METADATA));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ resource: RESOURCE, authorization_servers: [ISSUER], scopes_supported: ['notes:read', 'notes:write', 'profile', 'email'] });
  });

  it('M2: without a valid access token for this resource it answers 401 and says where to sign in', async () => {
    const { rpc } = setup();
    const none = (await rpc(null, 'tools/list')).res;
    expect(none.status).toBe(401);
    expect(none.headers.get('www-authenticate')).toBe(`Bearer resource_metadata="${METADATA}", scope="notes:read notes:write profile email"`);
    for (const token of [
      await sign({ sub: 'u1', scope: 'notes:read' }, { aud: 'https://other.example/mcp' }),
      await sign({ sub: 'u1', scope: 'notes:read' }, { typ: 'JWT' }),
      await sign({ sub: 'u1', scope: 'notes:read' }, { exp: '-1m' }),
      'not-a-jwt',
    ]) {
      const res = (await rpc(token, 'tools/list')).res;
      expect(res.status).toBe(401);
      expect(res.headers.get('www-authenticate')).toContain('error="invalid_token"');
    }
  });

  it('M3: offers the tools the token’s scopes allow', async () => {
    const { rpc } = setup();
    const names = async (scope: string) => (await rpc(await tokenFor('u1', scope), 'tools/list')).body.result.tools.map((tool: { name: string }) => tool.name);
    expect(await names('openid')).toEqual(['whoami']);
    expect(await names('openid notes:read')).toEqual(['whoami', 'list_notes']);
    expect(await names('notes:read notes:write')).toEqual(['whoami', 'list_notes', 'add_note', 'delete_note']);
    const init = await rpc(await tokenFor('u1', 'openid'), 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    expect(init.body.result.serverInfo.name).toBe('madauth-demo-notes');
  });

  it('M4: adds, lists and deletes the user’s own notes, at most a few', async () => {
    const { call } = setup();
    const grace = await tokenFor('u1', 'notes:read notes:write');
    const alan = await tokenFor('u2', 'notes:read notes:write');
    const added = JSON.parse((await call(grace, 'add_note', { text: '  Buy milk ' })).content[0].text);
    expect(added).toMatchObject({ text: 'Buy milk' });
    expect(JSON.parse((await call(grace, 'list_notes')).content[0].text)).toEqual([added]);
    expect(JSON.parse((await call(alan, 'list_notes')).content[0].text)).toEqual([]);
    expect(await call(alan, 'delete_note', { id: added.id })).toMatchObject({ isError: true });
    expect((await call(grace, 'add_note', { text: 'x'.repeat(501) })).isError).toBe(true);
    for (let i = 1; i < MAX_NOTES; i++) await call(grace, 'add_note', { text: `note ${i}` });
    expect(await call(grace, 'add_note', { text: 'one too many' })).toMatchObject({ isError: true });
    expect(await call(grace, 'delete_note', { id: added.id })).toMatchObject({ content: [{ text: 'Deleted.' }] });
    expect(JSON.parse((await call(grace, 'list_notes')).content[0].text)).toHaveLength(MAX_NOTES - 1);
  });

  it('M5: whoami asks madAuth’s user info endpoint with the token', async () => {
    const { call, userinfo } = setup();
    const token = await tokenFor('u1', 'openid profile email');
    const answer = JSON.parse((await call(token, 'whoami')).content[0].text);
    expect(answer).toMatchObject({ sub: 'u1', name: 'Grace Hopper', email: 'grace@example.com', scopes: ['openid', 'profile', 'email'] });
    expect(userinfo).toEqual([`${ISSUER}/auth/oidc/userinfo Bearer ${token}`]);
    const ended = await setup(401).call(token, 'whoami');
    expect(ended).toMatchObject({ isError: true, content: [{ text: expect.stringContaining('reconnect') }] });
  });

  it('M6: other paths are not found', async () => {
    expect((await setup().handler(new Request(`${ISSUER}/demo/other`))).status).toBe(404);
  });
});

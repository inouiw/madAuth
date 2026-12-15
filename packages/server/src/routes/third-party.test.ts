// Chat apps (Claude, ChatGPT) as third-party clients of the OpenID Connect provider: client ID metadata documents, the
// resource indicator, the app's scopes, the consent on the app's page and the user's connections. Described in "Chat
// apps and other third-party clients" in docs/server.md; update the doc when changing it.
import { createHash, randomBytes } from 'node:crypto';
import { createLocalJWKSet, decodeJwt, jwtVerify } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { APP_ORIGIN, ISSUER, cookies, keyService, passwordApp, post, setClaims, signUpVerified } from '../test/helpers.js';
import { Users } from '../users.js';
import { Connections } from '../connections.js';
import { CHATGPT_DOC, CHATGPT_ID, CLAUDE_CODE_DOC, CLAUDE_CODE_ID } from '../test/third-party.js';

const RESOURCE = 'https://projectmatch.io/mcp';
const CHATGPT_REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect';
const SCOPES_URL = `${APP_ORIGIN}/api-scopes.json`;
const APP_SCOPES = {
  scopes: [
    { name: 'matches:read', description: 'Read your matches' },
    { name: 'profile:read', description: 'Read your profile' },
    { name: 'applications:write', description: 'Send applications in your name' },
    { name: 'billing:write', description: 'Change billing', role: 'staff' },
    { name: 'admin:all', description: 'Everything' },
  ],
};
const SETTING = {
  hosts: ['claude.ai', 'chatgpt.com'],
  resources: [RESOURCE],
  scopes: ['matches:read', 'profile:read', 'applications:write', 'billing:write'],
  consentUrl: '/connect',
};
const SCOPE = 'openid offline_access matches:read profile:read applications:write';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** The chat apps' hosts, publishing their documents; `docs` can be changed by a test. */
function chatHosts() {
  const docs = new Map<string, unknown>([
    [CHATGPT_ID, CHATGPT_DOC],
    [CLAUDE_CODE_ID, CLAUDE_CODE_DOC],
  ]);
  const fetch = (async (input: string | URL | Request) => {
    const url = String(input);
    if (url === SCOPES_URL) return Response.json(APP_SCOPES);
    return docs.has(url) ? Response.json(docs.get(url)) : new Response('not found', { status: 404 });
  }) as typeof globalThis.fetch;
  return { docs, fetch };
}

/** A server with Grace, an admin who signed up just now, and the chat apps allowed (unless `allow` is false). */
async function withChats(allow = true) {
  const hosts = chatHosts();
  const made = passwordApp({
    allowedOrigins: [APP_ORIGIN, ISSUER],
    apiKeyScopesUrl: SCOPES_URL,
    scopesFetch: hosts.fetch,
    clientMetadataFetch: hosts.fetch,
    clientMetadataResolve: async () => ['104.18.32.47'],
  });
  const cookie = `madauth_session=${await signUpVerified(made.app, made.hook)}`;
  await setClaims(made.store, 'grace@example.com', { roles: ['admin'] });
  const result = { ...made, hosts, cookie };
  if (allow) expect((await setThirdParty(result, SETTING)).status).toBe(200);
  return result;
}
type Made = Awaited<ReturnType<typeof withChats>>;

const setThirdParty = (made: { app: Made['app']; cookie: string }, value: unknown) => post(made.app, '/auth/admin/settings/set', { thirdPartyClients: value }, { Cookie: made.cookie });

const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};

/** A chat app's authorization request, as ChatGPT sends it. */
function authorizeUrl(params: Record<string, string | undefined> = {}) {
  const { verifier, challenge } = pkce();
  const url = new URL(`${ISSUER}/auth/oidc/authorize`);
  const all: Record<string, string | undefined> = {
    response_type: 'code',
    client_id: CHATGPT_ID,
    redirect_uri: CHATGPT_REDIRECT,
    scope: SCOPE,
    resource: RESOURCE,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'st-1',
    ...params,
  };
  for (const [key, value] of Object.entries(all)) if (value !== undefined) url.searchParams.set(key, value);
  return { url: url.toString(), verifier };
}

const get = (made: Made, url: string, cookie = made.cookie) => made.app.request(url, { headers: { Cookie: cookie } });
const location = (res: Response) => new URL(res.headers.get('location')!);
const consentCall = (made: Made, action: string, id: string, cookie = made.cookie) => post(made.app, `/auth/consent/${action}`, { id }, { Cookie: cookie });

/** Runs an authorization through the consent page (allowing it) and back: the redirect to the chat app. */
async function consentAndBack(made: Made, url: string) {
  const res = await get(made, url);
  expect(res.status).toBe(302);
  const page = location(res);
  expect(`${page.origin}${page.pathname}`).toBe(`${ISSUER}/connect`);
  const id = page.searchParams.get('madauth_consent')!;
  const approved = await consentCall(made, 'approve', id);
  expect(approved.status).toBe(200);
  const back = await get(made, (await approved.json()).redirectTo);
  expect(back.status).toBe(302);
  return location(back);
}

const tokenRequest = (made: Made, data: Record<string, string>) =>
  made.app.request(`${ISSUER}/auth/oidc/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(data).toString() });

/** The code for tokens, as ChatGPT exchanges it: a public client, with the resource. */
async function exchange(made: Made, back: URL, verifier: string, extra: Record<string, string> = {}) {
  return tokenRequest(made, { grant_type: 'authorization_code', code: back.searchParams.get('code')!, redirect_uri: CHATGPT_REDIRECT, client_id: CHATGPT_ID, code_verifier: verifier, resource: RESOURCE, ...extra });
}

/** Connects ChatGPT for Grace: the tokens. */
async function connect(made: Made, params: Record<string, string> = {}) {
  const request = authorizeUrl(params);
  const back = await consentAndBack(made, request.url);
  const res = await exchange(made, back, request.verifier);
  expect(res.status).toBe(200);
  return (await res.json()) as { access_token: string; refresh_token: string; id_token: string; scope: string };
}

const jwks = async (made: Made) => createLocalJWKSet(await (await made.app.request('/.well-known/jwks.json')).json());

describe('discovery for chat apps', () => {
  it('CC1: announces client ID metadata documents and the scopes chat apps may get once an admin allows them, also at the OAuth metadata URL', async () => {
    const made = await withChats(false);
    const before = await (await made.app.request('/.well-known/openid-configuration')).json();
    expect(before.client_id_metadata_document_supported).toBeUndefined();
    expect(before.scopes_supported).toEqual(['openid', 'profile', 'email', 'offline_access']);
    expect((await setThirdParty(made, SETTING)).status).toBe(200);
    for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
      const res = await made.app.request(path);
      expect(res.headers.get('access-control-allow-origin')).toBe('*');
      expect(await res.json()).toMatchObject({
        issuer: ISSUER,
        client_id_metadata_document_supported: true,
        token_endpoint_auth_methods_supported: expect.arrayContaining(['none']),
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        scopes_supported: ['openid', 'profile', 'email', 'offline_access', 'matches:read', 'profile:read', 'applications:write', 'billing:write'],
      });
    }
  });

  it('CC2: the admin setting is checked, answered, and turned off with null', async () => {
    const made = await withChats(false);
    for (const bad of [
      { ...SETTING, scopes: ['madauth:users:read'] },
      { ...SETTING, scopes: ['orders:read'] },
      { ...SETTING, hosts: ['https://claude.ai'] },
      { ...SETTING, consentUrl: 'https://evil.example.com/connect' },
    ]) {
      const res = await setThirdParty(made, bad);
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe('invalid_settings');
    }
    expect((await (await setThirdParty(made, SETTING)).json()).thirdPartyClients).toEqual(SETTING);
    expect((await (await post(made.app, '/auth/admin/settings/get', {}, { Cookie: made.cookie })).json()).thirdPartyClients).toEqual(SETTING);
    expect((await (await setThirdParty(made, null)).json()).thirdPartyClients).toBeNull();
    expect((await get(made, authorizeUrl().url)).status).toBe(400);
  });
});

describe('connecting a chat app', () => {
  it('CC3: the consent page reads the request; after "Allow" the chat app gets a code with its state and the issuer, and tokens for the resource', async () => {
    const made = await withChats();
    const request = authorizeUrl();
    const res = await get(made, request.url);
    const id = location(res).searchParams.get('madauth_consent')!;
    expect(id).toMatch(/^az_/);

    const lookup = await consentCall(made, 'lookup', id);
    expect(await lookup.json()).toMatchObject({
      id,
      client: { id: CHATGPT_ID, name: 'ChatGPT', host: 'chatgpt.com', logoUri: CHATGPT_DOC.logo_uri },
      redirectUri: CHATGPT_REDIRECT,
      scopes: [
        { name: 'openid', description: 'Know who you are' },
        { name: 'offline_access', description: 'Stay connected until you disconnect it' },
        { name: 'matches:read', description: 'Read your matches' },
        { name: 'profile:read', description: 'Read your profile' },
        { name: 'applications:write', description: 'Send applications in your name' },
      ],
    });
    // Nobody else reads or answers it.
    const other = `madauth_session=${await signUpVerified(made.app, made.hook, 'ada@example.com')}`;
    expect((await consentCall(made, 'lookup', id, other)).status).toBe(404);
    expect((await consentCall(made, 'approve', id, other)).status).toBe(404);

    const approved = await consentCall(made, 'approve', id);
    const back = location(await get(made, (await approved.json()).redirectTo));
    expect(`${back.origin}${back.pathname}`).toBe(CHATGPT_REDIRECT);
    expect(back.searchParams.get('state')).toBe('st-1');
    expect(back.searchParams.get('iss')).toBe(ISSUER);
    // Answered once.
    expect((await consentCall(made, 'approve', id)).status).toBe(404);

    const tokens = await exchange(made, back, request.verifier);
    expect(tokens.status).toBe(200);
    const body = await tokens.json();
    expect(body.scope).toBe(SCOPE);
    const access = await jwtVerify(body.access_token, await jwks(made), { issuer: ISSUER, audience: RESOURCE, typ: 'at+jwt' });
    expect(access.payload).toMatchObject({ client_id: CHATGPT_ID, scope: SCOPE });
    expect(access.payload.exp! - access.payload.iat!).toBe(15 * 60);
    expect(decodeJwt(body.id_token).aud).toBe(CHATGPT_ID);
    expect(body.refresh_token).toBeTruthy();
  });

  it('CC4: the same or fewer scopes are not asked for again; more scopes or prompt=consent are', async () => {
    const made = await withChats();
    await setClaims(made.store, 'grace@example.com', { roles: ['admin', 'staff'] });
    await connect(made);
    for (const scope of [SCOPE, 'matches:read offline_access']) {
      const res = await get(made, authorizeUrl({ scope }).url);
      expect(location(res).searchParams.get('code')).toBeTruthy();
    }
    expect(location(await get(made, authorizeUrl({ scope: `${SCOPE} billing:write` }).url)).searchParams.get('code')).toBeNull();
    expect(location(await get(made, authorizeUrl({ prompt: 'consent' }).url)).searchParams.get('madauth_consent')).toMatch(/^az_/);
    const silent = location(await get(made, authorizeUrl({ scope: 'billing:write', prompt: 'none' }).url));
    expect(silent.searchParams.get('error')).toBe('consent_required');
  });

  it('CC5: "Cancel" sends access_denied back, with the state and the issuer', async () => {
    const made = await withChats();
    const id = location(await get(made, authorizeUrl().url)).searchParams.get('madauth_consent')!;
    const denied = await consentCall(made, 'deny', id);
    const back = new URL((await denied.json()).redirectTo);
    expect(`${back.origin}${back.pathname}`).toBe(CHATGPT_REDIRECT);
    expect(Object.fromEntries(back.searchParams)).toMatchObject({ error: 'access_denied', state: 'st-1', iss: ISSUER });
    expect((await consentCall(made, 'approve', id)).status).toBe(404);
  });

  it('CC6: nobody signed in goes to the login page first; consenting takes a sign-in within ten minutes', async () => {
    const made = await withChats();
    const anonymous = await made.app.request(authorizeUrl().url);
    expect(location(anonymous).searchParams.get('madauth_return')).toContain('/auth/oidc/authorize');

    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 11 * 60 * 1000);
    const old = await get(made, authorizeUrl().url);
    const login = location(old);
    expect(login.searchParams.get('madauth_return')).toContain('client_id=https');
    // The old session ended, so the login page shows the dialog.
    expect(cookies(old).madauth_session.value).toBe('');
  });

  it('CC7: a connected chat app comes back without a new sign-in; an approval long after the sign-in asks for one', async () => {
    const made = await withChats();
    await connect(made);
    const id = location(await get(made, authorizeUrl({ prompt: 'consent' }).url)).searchParams.get('madauth_consent')!;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 15 * 60 * 1000);
    expect(location(await get(made, authorizeUrl().url)).searchParams.get('code')).toBeTruthy();
    vi.setSystemTime(Date.now() + 6 * 60 * 1000);
    expect((await consentCall(made, 'approve', id)).status).toBe(404);
  });

  it('CC8: Claude Code, a native app, comes back to this computer on any port', async () => {
    const made = await withChats();
    const request = authorizeUrl({ client_id: CLAUDE_CODE_ID, redirect_uri: 'http://localhost:51234/callback' });
    const back = await consentAndBack(made, request.url);
    expect(back.origin).toBe('http://localhost:51234');
    const res = await exchange(made, back, request.verifier, { client_id: CLAUDE_CODE_ID, redirect_uri: 'http://localhost:51234/callback' });
    expect(res.status).toBe(200);
  });
});

describe('what a chat app can’t do', () => {
  it('CC9: a client ID that isn’t on an allowed host, or whose document doesn’t fit, gets an error page, never a redirect', async () => {
    const made = await withChats();
    made.hosts.docs.set('https://chatgpt.com/secret.json', { ...CHATGPT_DOC, client_id: 'https://chatgpt.com/secret.json', client_secret: 'x' });
    made.hosts.docs.set('https://chatgpt.com/other.json', { ...CHATGPT_DOC });
    for (const params of [
      { client_id: 'https://evil.example.com/client.json' },
      { client_id: 'https://chatgpt.com:443/oauth/client.json' },
      { client_id: 'https://chatgpt.com/missing.json' },
      { client_id: 'https://chatgpt.com/secret.json' },
      { client_id: 'https://chatgpt.com/other.json' },
      { redirect_uri: 'https://evil.example.com/cb' },
      { redirect_uri: undefined },
    ]) {
      const res = await get(made, authorizeUrl(params).url);
      expect(res.status, JSON.stringify(params)).toBe(400);
      expect(res.headers.get('location')).toBeNull();
    }
  });

  it('CC10: a document on a host that resolves to a private address is never fetched', async () => {
    const hosts = chatHosts();
    const fetched: string[] = [];
    const made = passwordApp({
      allowedOrigins: [APP_ORIGIN, ISSUER],
      apiKeyScopesUrl: SCOPES_URL,
      scopesFetch: hosts.fetch,
      clientMetadataFetch: (async (url: string) => (fetched.push(url), hosts.fetch(url))) as typeof fetch,
      clientMetadataResolve: async () => ['169.254.169.254'],
    });
    const cookie = `madauth_session=${await signUpVerified(made.app, made.hook)}`;
    await setClaims(made.store, 'grace@example.com', { roles: ['admin'] });
    await setThirdParty({ app: made.app, cookie }, SETTING);
    expect((await made.app.request(authorizeUrl().url, { headers: { Cookie: cookie } })).status).toBe(400);
    expect(fetched).toEqual([]);
  });

  it('CC11: no resource, another resource, madAuth’s scopes, scopes the admin didn’t allow, and a role the user lacks are refused', async () => {
    const made = await withChats();
    const cases: [Record<string, string | undefined>, string][] = [
      [{ resource: undefined }, 'invalid_target'],
      [{ resource: 'https://projectmatch.io/api' }, 'invalid_target'],
      [{ scope: 'openid madauth:claims:read' }, 'invalid_scope'],
      [{ scope: 'openid admin:all' }, 'invalid_scope'],
      [{ scope: 'openid email' }, 'invalid_scope'],
      [{ scope: '' }, 'invalid_scope'],
      [{ scope: 'openid billing:write' }, 'access_denied'],
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
    ];
    for (const [params, error] of cases) {
      const back = location(await get(made, authorizeUrl(params).url));
      expect(back.searchParams.get('error'), JSON.stringify(params)).toBe(error);
      expect(back.searchParams.get('iss')).toBe(ISSUER);
    }
    // With the role, the scope is the user's to give.
    await setClaims(made.store, 'grace@example.com', { roles: ['admin', 'staff'] });
    expect(location(await get(made, authorizeUrl({ scope: 'openid billing:write' }).url)).searchParams.get('madauth_consent')).toMatch(/^az_/);
  });

  it('CC12: at the token endpoint a chat app sends no secret, keeps its resource, and gets neither the device flow nor the token exchange', async () => {
    const made = await withChats();
    const request = authorizeUrl();
    const back = await consentAndBack(made, request.url);
    expect((await exchange(made, back, request.verifier, { client_secret: 'x' })).status).toBe(401);
    expect((await (await exchange(made, back, request.verifier, { resource: 'https://projectmatch.io/api' })).json()).error).toBe('invalid_target');
    expect((await tokenRequest(made, { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: CHATGPT_ID, device_code: 'x' })).status).toBe(400);
    const device = await made.app.request(`${ISSUER}/auth/oidc/device`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: `client_id=${encodeURIComponent(CHATGPT_ID)}` });
    expect((await device.json()).error).toBe('unauthorized_client');
    expect((await tokenRequest(made, { grant_type: 'authorization_code', code: 'x', client_id: 'https://evil.example.com/c.json', redirect_uri: CHATGPT_REDIRECT, code_verifier: request.verifier })).status).toBe(401);
  });

  it('CC13: refresh tokens rotate for the resource; a used one ends the chain; a host taken off the list stops refreshing', async () => {
    const made = await withChats();
    const first = await connect(made);
    const refresh = (token: string, extra: Record<string, string> = {}) => tokenRequest(made, { grant_type: 'refresh_token', refresh_token: token, client_id: CHATGPT_ID, ...extra });
    const second = await refresh(first.refresh_token, { resource: RESOURCE });
    expect(second.status).toBe(200);
    const renewed = await second.json();
    expect(decodeJwt(renewed.access_token).aud).toBe(RESOURCE);
    expect((await (await refresh(renewed.refresh_token, { resource: 'https://projectmatch.io/api' })).json()).error).toBe('invalid_target');
    // The first token again: the chain ends, the newer token with it.
    expect((await (await refresh(first.refresh_token)).json()).error).toBe('invalid_grant');
    expect((await (await refresh(renewed.refresh_token)).json()).error).toBe('invalid_grant');

    // The consent stays: the next authorization gets its code at once.
    const request = authorizeUrl();
    const again = await (await exchange(made, location(await get(made, request.url)), request.verifier)).json();
    expect((await setThirdParty(made, { ...SETTING, hosts: ['claude.ai'] })).status).toBe(200);
    const log = vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect((await refresh(again.refresh_token)).status).toBe(401);
    expect(String(log.mock.calls.at(-1)![0])).toContain(`"${CHATGPT_ID}": the client is unknown or not allowed (any more)`);
  });

  it('CC14: a scope the admin no longer allows, or whose role the user lost, drops out at the refresh', async () => {
    const made = await withChats();
    await setClaims(made.store, 'grace@example.com', { roles: ['admin', 'staff'] });
    const tokens = await connect(made, { scope: `${SCOPE} billing:write` });
    await setClaims(made.store, 'grace@example.com', { roles: ['admin'] });
    await setThirdParty(made, { ...SETTING, scopes: ['matches:read', 'billing:write'] });
    const res = await tokenRequest(made, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CHATGPT_ID });
    expect((await res.json()).scope).toBe('openid offline_access matches:read');
  });
});

describe('registered applications', () => {
  it('CC15: keep their behaviour: resource is not looked at, and the access token is for the client', async () => {
    const made = await withChats();
    const added = await (await post(made.app, '/auth/admin/clients/add', { name: 'Grafana', public: true, redirectUris: ['https://grafana.example.org/cb'] }, { Cookie: made.cookie })).json();
    const { verifier, challenge } = pkce();
    const url = authorizeUrl({ client_id: added.client.id, redirect_uri: 'https://grafana.example.org/cb', scope: 'openid', code_challenge: challenge, resource: 'https://other.example.com' }).url;
    const back = location(await get(made, url));
    const res = await tokenRequest(made, { grant_type: 'authorization_code', code: back.searchParams.get('code')!, redirect_uri: 'https://grafana.example.org/cb', client_id: added.client.id, code_verifier: verifier, resource: 'https://other.example.com' });
    expect(decodeJwt((await res.json()).access_token).aud).toBe(added.client.id);
  });
});

describe('connections', () => {
  it('CC16: the user lists their connected chat apps and ends one: its refresh tokens and the consent go', async () => {
    const log = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const made = await withChats();
    const tokens = await connect(made);
    const list = await (await get(made, '/auth/connections')).json();
    expect(list.connections).toEqual([
      { id: expect.stringMatching(/^con_/), clientId: CHATGPT_ID, name: 'ChatGPT', host: 'chatgpt.com', scopes: SCOPE.split(' '), createdAt: expect.any(Number), lastUsedAt: expect.any(Number) },
    ]);
    expect((await post(made.app, '/auth/connections/revoke', { id: 'con_nope' }, { Cookie: made.cookie })).status).toBe(404);
    expect((await post(made.app, '/auth/connections/revoke', { id: list.connections[0].id }, { Cookie: made.cookie })).status).toBe(200);
    expect((await (await get(made, '/auth/connections')).json()).connections).toEqual([]);
    const refresh = await tokenRequest(made, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CHATGPT_ID });
    expect((await refresh.json()).error).toBe('invalid_grant');
    expect(String(log.mock.calls.at(-1)![0])).toBe(`[madauth] Refresh refused for the client "${CHATGPT_ID}": the token is unknown, or its connection ended before.`);
    expect(location(await get(made, authorizeUrl().url)).searchParams.get('madauth_consent')).toMatch(/^az_/);
    expect((await made.app.request('/auth/connections')).status).toBe(401);
  });

  it('CC18: a client assertion (ChatGPT names private_key_jwt) is not checked; tokens a disconnect at the same time missed don\'t work', async () => {
    const log = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const made = await withChats();
    const request = authorizeUrl();
    const back = await consentAndBack(made, request.url);
    const assertion = { client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: 'e30.e30.x' };
    const res = await exchange(made, back, request.verifier, assertion);
    expect(res.status).toBe(200);
    const tokens = await res.json();

    // The consent goes as if a disconnect ran while this refresh was under way: the rotated token goes too.
    await made.store.delete('oidcConsent', { clientId: CHATGPT_ID });
    const refresh = await tokenRequest(made, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CHATGPT_ID });
    expect(await refresh.json()).toMatchObject({ error: 'invalid_grant', error_description: 'The user disconnected this client.' });
    expect(String(log.mock.calls.at(-1)![0])).toContain('the user disconnected it.');
    expect(await made.store.findMany('oidcRefreshToken', { clientId: CHATGPT_ID })).toEqual([]);

    // A code issued just before the disconnect gets no tokens either.
    const again = authorizeUrl();
    const code = await consentAndBack(made, again.url);
    await made.store.delete('oidcConsent', { clientId: CHATGPT_ID });
    expect((await (await exchange(made, code, again.verifier)).json()).error).toBe('invalid_grant');
    expect(await made.store.findMany('oidcRefreshToken', { clientId: CHATGPT_ID })).toEqual([]);
  });

  it('CC17: ending the other sessions, a sign-in reset and deleting the user end every connection', async () => {
    const made = await withChats();
    const tokens = await connect(made);
    const ended = await post(made.app, '/auth/sessions/end-others', {}, { Cookie: made.cookie });
    expect(ended.status).toBe(200);
    const cookie = `madauth_session=${cookies(ended).madauth_session.value}`;
    expect((await (await get(made, '/auth/connections', cookie)).json()).connections).toEqual([]);
    expect((await (await tokenRequest(made, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CHATGPT_ID })).json()).error).toBe('invalid_grant');

    // The records go with a reset and a deletion, not only out of sight.
    const users = new Users(made.store, keyService);
    const grace = (await users.findByEmail('grace@example.com'))!;
    await made.store.create('oidcConsent', { id: 'con_x', userId: grace.id, clientId: CHATGPT_ID, name: 'ChatGPT', scope: 'openid', sessionVersion: 0, createdAt: 1, updatedAt: 1, lastUsedAt: 1 });
    await users.resetSignIn(grace.id);
    expect(await made.store.findMany('oidcConsent', { userId: grace.id })).toEqual([]);
    await made.store.create('oidcAuthorization', { id: 'az_x', userId: grace.id, clientId: CHATGPT_ID, clientName: 'ChatGPT', logoUri: null, params: '{}', scope: 'openid', expiresAt: Date.now() + 1000 });
    await users.deleteById(grace.id);
    expect(await made.store.findMany('oidcAuthorization', { userId: grace.id })).toEqual([]);
  });

  it('CC19: expired authorizations of users who never came back go when another one starts', async () => {
    const made = await withChats();
    await made.store.create('oidcAuthorization', { id: 'az_old', userId: 'someone-else', clientId: CHATGPT_ID, clientName: 'ChatGPT', logoUri: null, params: '{}', scope: 'openid', expiresAt: Date.now() - 1 });
    await new Connections(made.store).startPending({ userId: 'grace', clientId: CHATGPT_ID, clientName: 'ChatGPT', logoUri: null, params: '{}', scope: 'openid' });
    expect(await made.store.findOne('oidcAuthorization', { id: 'az_old' })).toBeNull();
  });
});

// Impersonation: who may act as whom, what an impersonated session can't do, and how it ends. See "Impersonation"
// in docs/server.md.
import { createLocalJWKSet, decodeJwt } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { allowedWhileImpersonating } from './impersonation.js';
import { loadConfig } from './load-config.js';
import { madauthSchema, type StoreAdapter } from './store/schema.js';
import { ALL_EVENTS, APP_ORIGIN, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, ISSUER, WEBHOOK_SECRET, WEBHOOK_URL, cookies, keyService, passwordApp, post, setClaims, setMethods, signUpVerified, signingKey, type RecordingWebhook } from './test/helpers.js';
import { signToken } from './tokens.js';
import { createSessionVerifier } from './verify.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const MINUTE = 60 * 1000;
const ACTOR = 'support@example.com';
const TARGET = 'grace@example.com';
type App = ReturnType<typeof passwordApp>['app'];

/** Moves the clock forward without touching timers, so scrypt's callbacks still run. */
const advance = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });

/** A browser: keeps the cookies each answer sets, drops those it deletes or that ran out. */
function browser(app: App) {
  const jar = new Map<string, { value: string; until: number }>();
  const header = () => [...jar].filter(([, cookie]) => cookie.until > Date.now()).map(([name, cookie]) => `${name}=${cookie.value}`).join('; ');
  const keep = (res: Response) => {
    for (const [name, { value, attrs }] of Object.entries(cookies(res))) {
      if (attrs['max-age'] === '0' || !value) jar.delete(name);
      else jar.set(name, { value, until: Date.now() + Number(attrs['max-age'] ?? 1e9) * 1000 });
    }
    return res;
  };
  return {
    jar,
    header,
    cookie: (name: string) => jar.get(name)?.value,
    post: async (path: string, body: unknown = {}) => keep(await post(app, path, body, { Cookie: header() })),
    get: async (path: string) => keep(await app.request(path, { headers: { Cookie: header() } })),
    session: async () => ((await keep(await app.request('/auth/session', { headers: { Cookie: header() } })).json()) as { user?: Record<string, any> }).user ?? null,
  };
}
type Browser = ReturnType<typeof browser>;

const PASSWORD = 'correct horse battery';
const signInAs = async (at: Browser, email: string) => {
  const res = await at.post('/auth/password/signin', { email, password: PASSWORD });
  expect(res.status).toBe(200);
  return ((await res.json()) as { user: { id: string; sessionId: string } }).user;
};

/** A user with the role `impersonate`, signed in at a browser, and Grace, whom they can act as. */
async function scene(overrides: Parameters<typeof passwordApp>[0] = {}) {
  const { app, hook, store } = passwordApp({ github: { clientId: GITHUB_CLIENT_ID, clientSecret: GITHUB_CLIENT_SECRET }, ...overrides });
  await signUpVerified(app, hook, ACTOR);
  await signUpVerified(app, hook, TARGET);
  await setClaims(store, ACTOR, { roles: ['impersonate'] });
  await setClaims(store, TARGET, { plan: 'pro' });
  const at = browser(app);
  const actor = await signInAs(at, ACTOR);
  hook.calls.length = 0;
  return { app, hook, store, at, actor };
}
const start = (at: Browser, body: Record<string, unknown> = {}) => at.post('/auth/impersonation/start', { email: TARGET, ...body });
const codeOf = async (res: Response) => ((await res.json()) as { error?: string }).error;
const events = (hook: RecordingWebhook, type: string) => hook.calls.filter((call) => call.type === type).map((call) => call.data);
const dump = async (store: StoreAdapter) =>
  JSON.stringify(await Promise.all((Object.keys(madauthSchema.models) as (keyof typeof madauthSchema.models)[]).filter((model) => model !== 'session').map((model) => store.findMany(model, {}))));

describe('starting an impersonation', () => {
  it('IM1: the session is the user, names the actor, and lasts 30 minutes; the user gets an e-mail and the webhook the event', async () => {
    const { at, hook, actor } = await scene();
    const before = Date.now();
    const res = await start(at, { reason: '  Ticket 4711\n', locale: 'de' });
    expect(res.status).toBe(200);
    const { user, notified } = (await res.json()) as { user: Record<string, any>; notified: boolean };
    expect(user).toMatchObject({ email: TARGET, claims: { plan: 'pro' }, amr: ['impersonation'], actor: { id: actor.id } });
    expect(notified).toBe(true);
    expect(user.actor.expiresAt - before).toBeGreaterThan(29 * MINUTE);
    expect(user.actor.expiresAt - before).toBeLessThanOrEqual(30 * MINUTE);

    const token = decodeJwt(at.cookie('madauth_session')!);
    expect(token).toMatchObject({ sub: user.id, act: { sub: actor.id }, sid: user.sessionId, amr: ['impersonation'] });
    expect(token.exp! * 1000).toBe(user.actor.expiresAt);
    expect(token).not.toHaveProperty('auth_time');
    expect(cookies(res).madauth_impersonation.attrs).toMatchObject({ path: '/auth', httponly: true, secure: true, samesite: 'Lax' });
    // The actor's own renewal token stays as it was.
    expect(cookies(res)).not.toHaveProperty('madauth_renewal');

    const times = { startedAt: expect.any(Number), expiresAt: user.actor.expiresAt };
    expect(hook.types()).toEqual(['email.send_impersonated', 'user.impersonated']);
    expect(hook.calls[0].data).toEqual({ to: TARGET, user: { id: user.id, name: 'Grace Hopper' }, reason: 'Ticket 4711', site: 'app.example.com', locale: 'de', ...times });
    expect(hook.calls[1].data).toEqual({ user: { id: user.id, email: TARGET, name: 'Grace Hopper', claims: { plan: 'pro' } }, by: ACTOR, actorId: actor.id, session: { id: user.sessionId }, reason: 'Ticket 4711', ...times });
    expect(await at.session()).toEqual(user);
  });

  it('IM2: a backend sees who acts, and nobody in an ordinary session', async () => {
    const { at, actor } = await scene();
    const verify = createSessionVerifier({ issuer: ISSUER, jwks: createLocalJWKSet({ keys: await keyService.verificationKeys() }) });
    expect(await verify(at.header())).not.toHaveProperty('actor');
    await start(at);
    expect(await verify(at.header())).toMatchObject({ email: TARGET, actor: { id: actor.id } });
    // Neither the impersonation's own token nor a session token passes as the other.
    expect(await verify(at.cookie('madauth_impersonation')!)).toBeNull();
  });

  it('IM3: takes the role impersonate; admin alone does not do', async () => {
    const { at, store, hook } = await scene();
    for (const claims of [null, { roles: ['admin'] }, { roles: ['editor'] }]) {
      await setClaims(store, ACTOR, claims);
      const res = await start(at);
      expect([res.status, await codeOf(res)]).toEqual([403, 'forbidden']);
    }
    await setClaims(store, ACTOR, { roles: ['admin', 'impersonate'] });
    expect((await start(at)).status).toBe(200);
    expect(events(hook, 'user.impersonated')).toHaveLength(1);
  });

  it('IM4: never an admin, another holder of the role, oneself, or someone whose address is not confirmed', async () => {
    const { app, at, store, hook } = await scene();
    for (const roles of [['admin'], ['impersonate'], ['admin', 'impersonate']]) {
      await setClaims(store, TARGET, { roles });
      const res = await start(at);
      expect([res.status, await codeOf(res)]).toEqual([403, 'user_not_impersonable']);
    }
    expect(await codeOf(await start(at, { email: ACTOR }))).toBe('user_not_impersonable');
    await post(app, '/auth/password/signup', { email: 'new@example.com', password: PASSWORD, redirectTo: APP_ORIGIN });
    expect(await codeOf(await start(at, { email: 'new@example.com' }))).toBe('user_not_impersonable');
    expect(events(hook, 'email.send_impersonated')).toEqual([]);
    expect((await at.session())?.email).toBe(ACTOR);
  });

  it('IM5: takes a sign-in within two minutes, a known user and a short reason', async () => {
    const { at } = await scene();
    expect(await codeOf(await start(at, { email: 'nobody@example.com' }))).toBe('user_not_found');
    expect(await codeOf(await start(at, { userId: 'usr_nobody' }))).toBe('user_not_found');
    expect(await codeOf(await start(at, { email: 'no address' }))).toBe('invalid_email');
    expect(await codeOf(await start(at, { reason: 'x'.repeat(201) }))).toBe('invalid_options');
    expect(await codeOf(await start(at, { reason: 7 }))).toBe('invalid_options');
    advance(2 * MINUTE + 1000);
    const late = await start(at);
    expect([late.status, await codeOf(late)]).toEqual([401, 'reauth_required']);
  });

  it('IM6: nobody signed in, or without the renewal token to come back with, starts nothing', async () => {
    const { app, at, hook } = await scene();
    expect(await codeOf(await start(browser(app)))).toBe('no_session');
    at.jar.delete('madauth_renewal');
    expect(await codeOf(await start(at))).toBe('reauth_required');
    expect(hook.calls).toEqual([]);
  });

  it('IM7: without the e-mail there is no impersonation, when the receiver takes the type', async () => {
    const { at, hook } = await scene();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    hook.fail = 500;
    const res = await start(at);
    expect([res.status, await codeOf(res)]).toEqual([503, 'temporarily_unavailable']);
    expect(res.headers.getSetCookie().join()).not.toContain('madauth_impersonation');
    expect((await at.session())?.email).toBe(ACTOR);
    // The event is told as every event: a failure is logged.
    hook.failOnly = (type) => type === 'user.impersonated';
    expect((await start(at)).status).toBe(200);
  });

  it('IM8: a receiver without the type: the answer and the log say that the user was not told', async () => {
    const events = new Set([...ALL_EVENTS].filter((type) => type !== 'email.send_impersonated'));
    const { at, hook } = await scene({ webhook: { url: WEBHOOK_URL, secret: WEBHOOK_SECRET, events } });
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(await (await start(at)).json()).toMatchObject({ notified: false });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('email.send_impersonated'));
    expect(hook.types()).toEqual(['user.impersonated']);
  });

  it('IM9: IMPERSONATION_TTL is 30 minutes by default and an hour at most', async () => {
    const env = { MADAUTH_ISSUER: ISSUER, MADAUTH_KEY_SERVICE: 'local', MADAUTH_SIGNING_KEY: JSON.stringify(signingKey), ALLOWED_ORIGINS: APP_ORIGIN, DATABASE_URL: 'sqlite::memory:' };
    expect((await loadConfig(env)).impersonationTtlSeconds).toBe(1800);
    expect((await loadConfig({ ...env, IMPERSONATION_TTL: '3600' })).impersonationTtlSeconds).toBe(3600);
    for (const value of ['3601', '59', '1.5', 'x']) await expect(loadConfig({ ...env, IMPERSONATION_TTL: value })).rejects.toThrow(/IMPERSONATION_TTL must be/);
  });
});

describe('the end of an impersonation', () => {
  it("IM10: ending it goes back to the actor's own session, with its sign-in as it was", async () => {
    const { at, hook, store, actor } = await scene();
    const { user } = (await (await start(at)).json()) as { user: { id: string; sessionId: string } };
    const res = await at.post('/auth/impersonation/end');
    expect(res.status).toBe(200);
    expect(((await res.json()) as { user: unknown }).user).toMatchObject({ id: actor.id, email: ACTOR, sessionId: actor.sessionId, amr: ['pwd'] });
    expect(at.cookie('madauth_impersonation')).toBeUndefined();
    expect(decodeJwt(at.cookie('madauth_session')!)).not.toHaveProperty('act');
    expect(await store.findOne('session', { id: user.sessionId })).toBeNull();
    expect(events(hook, 'user.session_ended')).toEqual([{ user: expect.objectContaining({ id: user.id }), session: { id: user.sessionId }, reason: 'impersonation_over' }]);
    // Once more, e.g. from a second tab: the same answer.
    expect((await at.post('/auth/impersonation/end')).status).toBe(200);
  });

  it('IM11: it ends by itself after 30 minutes, however often it is used, back in the own session', async () => {
    const { at } = await scene({ sessionTtlSeconds: 600 });
    await start(at);
    for (let i = 0; i < 5; i++) {
      advance(5.5 * MINUTE);
      expect(await at.session()).toMatchObject({ email: TARGET });
      const { iat, exp } = decodeJwt(at.cookie('madauth_session')!);
      expect(exp! - iat!).toBeLessThanOrEqual(600);
    }
    const { exp } = decodeJwt(at.cookie('madauth_session')!);
    expect(exp).toBe(decodeJwt(at.cookie('madauth_impersonation')!).exp);
    advance(3 * MINUTE);
    const back = await at.session();
    expect(back).toMatchObject({ email: ACTOR });
    expect(back).not.toHaveProperty('actor');
  });

  it("IM12: it ends when the actor loses the role or their own session, and when the user becomes an admin, resets or ends it", async () => {
    const ways: [string, (s: Awaited<ReturnType<typeof scene>>, sid: string, userId: string) => Promise<unknown>, string | null][] = [
      ['the role goes', ({ store }) => setClaims(store, ACTOR, {}), ACTOR],
      ['the own session ends', ({ store, actor }) => store.delete('session', { id: actor.sessionId }), null],
      ['the user becomes an admin', ({ store }) => setClaims(store, TARGET, { roles: ['admin'] }), ACTOR],
      ['a password reset', ({ store }, _sid, id) => store.update('user', { id }, { sessionVersion: 7 }), ACTOR],
      ['the user is gone', ({ store }, _sid, id) => store.delete('user', { id }), ACTOR],
    ];
    for (const [way, act, next] of ways) {
      const s = await scene();
      const { user } = (await (await start(s.at)).json()) as { user: { id: string; sessionId: string } };
      await act(s, user.sessionId, user.id);
      expect((await s.at.session())?.email ?? null, way).toBe(next);
      expect(s.at.cookie('madauth_impersonation'), way).toBeUndefined();
    }
  });

  it('IM13: the user sees the impersonation among their sessions, without the device of whoever acts, and ends it', async () => {
    const { app, at, hook } = await scene();
    const { user } = (await (await start(at)).json()) as { user: { sessionId: string } };
    const own = browser(app);
    await signInAs(own, TARGET);
    const { sessions } = (await (await own.get('/auth/sessions')).json()) as { sessions: Record<string, unknown>[] };
    expect(sessions.find((session) => session.id === user.sessionId)).toMatchObject({ current: false, amr: ['impersonation'], ip: null, browser: null, os: null, signedInAt: null });
    expect((await own.post('/auth/sessions/end', { id: user.sessionId })).status).toBe(204);
    expect((await at.session())?.email).toBe(ACTOR);
    expect(events(hook, 'user.session_ended')).toHaveLength(1);
  });

  it('IM14: signing out ends both sessions', async () => {
    const { at, store, actor } = await scene();
    const { user } = (await (await start(at)).json()) as { user: { sessionId: string } };
    expect((await at.post('/auth/logout')).status).toBe(204);
    expect([...at.jar.keys()]).toEqual([]);
    expect(await store.findOne('session', { id: user.sessionId })).toBeNull();
    expect(await store.findOne('session', { id: actor.sessionId })).toBeNull();
  });

  it("IM15: the session token alone, without the impersonation or the actor's own session, is no session at madAuth", async () => {
    const { app, at } = await scene();
    await start(at);
    const session = `madauth_session=${at.cookie('madauth_session')}`;
    const impersonation = `madauth_impersonation=${at.cookie('madauth_impersonation')}`;
    for (const cookie of [session, `${session}; ${impersonation}`]) {
      expect((await app.request('/auth/session', { headers: { Cookie: cookie } })).status).toBe(401);
      expect(await codeOf(await post(app, '/auth/account/delete', {}, { Cookie: cookie }))).toBe('no_session');
    }
  });

  it("IM16: another actor's session does not carry an impersonation it didn't start", async () => {
    const { app, at, store, hook } = await scene();
    await start(at);
    await signUpVerified(app, hook, 'other@example.com');
    await setClaims(store, 'other@example.com', { roles: ['impersonate'] });
    const other = browser(app);
    await signInAs(other, 'other@example.com');
    other.jar.set('madauth_impersonation', at.jar.get('madauth_impersonation')!);
    expect((await other.session())?.email).toBe('other@example.com');
  });

  it("IM17: the user's new claims and address show at the next check", async () => {
    const { at, store } = await scene();
    await start(at);
    await setClaims(store, TARGET, { plan: 'free' });
    expect(await at.session()).toMatchObject({ claims: { plan: 'free' }, actor: { id: expect.any(String) } });
    expect(decodeJwt(at.cookie('madauth_session')!)).toMatchObject({ claims: { plan: 'free' }, act: { sub: expect.any(String) } });
  });
});

describe('an impersonation and the own sessions', () => {
  it("IM25: doesn't end one of the user's own sessions, however many they have", async () => {
    const { at, store, hook } = await scene();
    const user = (await store.findOne('user', { emailNormalized: TARGET })) as { id: string; sessionVersion: number };
    const own = (await store.findMany('session', { userId: user.id })) as Record<string, unknown>[];
    for (let i = own.length; i < 50; i++) await store.create('session', { ...own[0], id: `ses_${i}` } as never);
    expect((await start(at)).status).toBe(200);
    expect(await store.findMany('session', { userId: user.id })).toHaveLength(51);
    expect(events(hook, 'user.session_ended')).toEqual([]);
  });

  it("IM26: keeps the actor's own session going, with a renewal time shorter than the impersonation", async () => {
    const { at } = await scene({ sessionTtlSeconds: 300, renewalTtlSeconds: 900 });
    await start(at);
    for (let i = 0; i < 5; i++) {
      advance(5 * MINUTE);
      expect((await at.session())?.email).toBe(TARGET);
    }
    advance(6 * MINUTE);
    expect((await at.session())?.email).toBe(ACTOR);
  });

  it('IM27: gives no new token to one the user ends during the check', async () => {
    const { at, store } = await scene({ sessionTtlSeconds: 300 });
    const { user } = (await (await start(at)).json()) as { user: { sessionId: string } };
    advance(3 * MINUTE);
    const update = store.update.bind(store);
    vi.spyOn(store, 'update').mockImplementation(async (model, where, patch) => {
      if (model === 'session' && where.id === user.sessionId) await store.delete('session', { id: user.sessionId });
      return update(model, where, patch);
    });
    expect((await at.session())?.email).toBe(ACTOR);
  });

  it('IM28: the log names who acts', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const { at, actor } = await scene();
    const { user } = (await (await start(at)).json()) as { user: { id: string } };
    expect(log).toHaveBeenCalledWith(expect.stringContaining(`${actor.id} acts as ${user.id}`));
  });
});

describe('what an impersonated session can not do', () => {
  /**
   * Every route an impersonated session may use, each for a reason: it only reads, ends the session, or does not look
   * at the session at all. A new route is refused until it is added to ALLOWED in impersonation.ts and here. Add only
   * one that changes nothing of the user's and gives out nothing that outlives the impersonation.
   */
  const ALLOWED = [
    'GET /auth/api-keys',
    'GET /auth/api-keys/scopes',
    'GET /auth/authenticator/status',
    'GET /auth/config',
    'GET /auth/connections',
    'GET /auth/methods',
    'GET /auth/oidc/authorize',
    'GET /auth/oidc/logout',
    'GET /auth/oidc/userinfo',
    'GET /auth/session',
    'GET /auth/sessions',
    'GET /auth/sms/status',
    'POST /auth/api-keys/verify',
    'POST /auth/impersonation/end',
    'POST /auth/logout',
    'POST /auth/oidc/authorize',
    'POST /auth/oidc/device',
    'POST /auth/oidc/logout',
    'POST /auth/oidc/nonce',
    'POST /auth/oidc/token',
    'POST /auth/oidc/userinfo',
  ];
  /** The routes outside /auth, which the refusal doesn't cover: public keys and metadata only. */
  const PUBLIC = ['GET /.well-known/jwks.json', 'GET /.well-known/oauth-authorization-server', 'GET /.well-known/openid-configuration', 'GET /.well-known/webhook-keys.json', 'GET /health'];

  /** Every route of the app, by method and path; the middleware (`ALL`) left out. */
  const routesOf = (app: App) => [...new Set(app.routes.filter((route) => route.method !== 'ALL').map((route) => `${route.method} ${route.path}`))].sort();

  it('IM18: every route of the app is refused but the listed ones, and nothing of the user changes', async () => {
    const { app, at, hook, store } = await scene();
    const routes = routesOf(app);
    // The ones that matter most are among them, so an app without them doesn't pass by accident.
    for (const route of ['password/add', 'password/change', 'email/change', 'passkey/register/verify', 'authenticator/remove', 'authenticator/recovery-codes', 'sms/setup', 'methods/remove', 'sessions/end-others', 'account/delete', 'api-keys/create', 'consent/approve', 'device/approve', 'impersonation/start']) {
      expect(routes).toContain(`POST /auth/${route}`);
    }
    expect(routes.filter((route) => !route.includes(' /auth/'))).toEqual(PUBLIC);

    await start(at);
    const before = await dump(store);
    hook.calls.length = 0;
    const cookie = at.header();
    const open: string[] = [];
    for (const route of routes.filter((r) => r.includes(' /auth/'))) {
      const [method, path] = route.split(' ');
      if (ALLOWED.includes(route)) {
        open.push(route);
        expect(allowedWhileImpersonating(method, path), route).toBe(true);
        continue;
      }
      const res = await app.request(path.replace(':id', 'github'), { method, headers: { Origin: APP_ORIGIN, Cookie: cookie, 'Content-Type': 'application/json' }, ...(method === 'POST' ? { body: '{}' } : {}) });
      expect([res.status, await codeOf(res)], route).toEqual([403, 'not_while_impersonating']);
    }
    expect(open).toEqual(ALLOWED);
    expect(await dump(store)).toBe(before);
    expect(hook.calls).toEqual([]);
    expect(await at.session()).toMatchObject({ email: TARGET });
  });

  it('IM19: an Authorization header, another method or another spelling of the path is no way around it', async () => {
    const { app, at } = await scene();
    await start(at);
    const headers = { Origin: APP_ORIGIN, Cookie: at.header(), 'Content-Type': 'application/json' };
    const withHeader = await app.request('/auth/account/delete', { method: 'POST', headers: { ...headers, Authorization: 'Bearer madauth_x' }, body: '{}' });
    expect(await codeOf(withHeader)).toBe('not_while_impersonating');
    for (const path of ['/auth/account/delete/', '/auth//account/delete', '/auth/%61ccount/delete', '/auth/session/../account/delete']) {
      const res = await app.request(path, { method: 'POST', headers, body: '{}' });
      expect([403, 404], path).toContain(res.status);
    }
    expect((await at.session())?.email).toBe(TARGET);
  });

  it("IM20: a provider's button goes back to the page with the error", async () => {
    const { at } = await scene();
    await start(at);
    const res = await at.get(`/auth/providers/github/start?link=1&return_to=${encodeURIComponent(`${APP_ORIGIN}/account`)}`);
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe(`${APP_ORIGIN}/account#madauth_error=not_while_impersonating&madauth_method=github`);
  });

  it('IM21: an application gets no authorization for the user, and no sign-in page either', async () => {
    const { app, at, store } = await scene();
    await setClaims(store, ACTOR, { roles: ['admin', 'impersonate'] });
    const added = (await (await at.post('/auth/admin/clients/add', { name: 'Wiki', redirectUris: ['https://wiki.example.com/cb'], public: true })).json()) as { client: { id: string } };
    await start(at);
    for (const prompt of ['', '&prompt=login', '&prompt=none']) {
      const query = `client_id=${added.client.id}&redirect_uri=${encodeURIComponent('https://wiki.example.com/cb')}&response_type=code&scope=openid&code_challenge=${'a'.repeat(43)}&code_challenge_method=S256&state=s${prompt}`;
      const res = await app.request(`/auth/oidc/authorize?${query}`, { headers: { Cookie: at.header() } });
      const back = new URL(res.headers.get('location')!);
      expect(back.origin).toBe('https://wiki.example.com');
      expect(back.searchParams.get('error')).toBe('access_denied');
      expect(back.searchParams.has('code')).toBe(false);
    }
    expect((await at.session())?.email).toBe(TARGET);
  });

  it('IM22: reading works: the methods, the sessions, the keys', async () => {
    const { at, store } = await scene();
    await setMethods(store, { password: {}, authenticator: {}, sms: {} });
    await start(at);
    for (const path of ['methods', 'sessions', 'api-keys', 'connections', 'authenticator/status', 'sms/status']) expect((await at.get(`/auth/${path}`)).status, path).toBe(200);
  });

  it('IM23: once it is over, the actor changes their own account again, also before the page has noticed', async () => {
    const { at, store } = await scene();
    await start(at);
    await setClaims(store, ACTOR, {});
    const res = await at.post('/auth/sessions/end-others');
    expect(res.status).toBe(200);
    expect((await at.session())?.email).toBe(ACTOR);
  });

  it('IM24: an impersonation token signed for another kind is none', async () => {
    const { at, actor } = await scene();
    const claims = { sub: 'usr_x', sv: 0, sid: 'ses_x', act: { sub: actor.id }, asid: actor.sessionId };
    at.jar.set('madauth_impersonation', { value: await signToken(keyService, ISSUER, 'madauth-renewal+jwt', claims, 600), until: Date.now() + 1e6 });
    expect((await at.session())?.email).toBe(ACTOR);
  });
});

import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { createLocalJWKSet, jwtVerify, type JWK } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { unstable_readConfig } from 'wrangler';
import { createApp } from '../app.js';
import { base32Decode, stepOf, totp } from '../authenticator.js';
import { generateSigningKey, generateWebhookKey } from '../keys.js';
import { loadConfig } from '../load-config.js';
import { hashPassword, verifyPassword } from '../password.js';
import { openD1Adapter } from '../store/d1.js';
import type { StoreAdapter } from '../store/schema.js';
import { createSqliteAdapter } from '../store/sqlite.js';
import { APP_ORIGIN, ISSUER, REDIRECT_TO, cookies, linkAndCode, post as postTo, setMethods, type WebhookCall } from '../test/helpers.js';
import { fakeVault } from '../test/vault.js';
import { softAuthenticator } from '../test/webauthn.js';
import { startWorker } from '../test/worker.js';
import { verifyWebhook, webhookKeys } from '../webhooks.js';
import { createWorker, type WorkerContext } from './cloudflare.js';

/** Listens on a free port of this machine, for the Worker: resolves to the address. */
const listen = async (server: Server): Promise<string> => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};

const signingKeys = JSON.stringify({ keys: [await generateSigningKey(), await generateWebhookKey()] });
const settings = { MADAUTH_ISSUER: ISSUER, MADAUTH_KEY_SERVICE: 'local', MADAUTH_SIGNING_KEY: signingKeys, ALLOWED_ORIGINS: APP_ORIGIN };

describe('the Worker in workerd, with a local D1', () => {
  const grace = { email: 'grace@example.com', password: 'correct horse battery' };
  const calls: (WebhookCall & { verified: boolean })[] = [];
  let receiver: Server;
  let worker: Awaited<ReturnType<typeof startWorker>>;
  let store: StoreAdapter;

  /** The Worker as `post` and the other helpers take an app. */
  const app = { request: (path: string, init?: RequestInit) => worker.request(new URL(path, ISSUER), init) } as Parameters<typeof postTo>[0];
  const headers = (cookie: string) => ({ 'User-Agent': 'Mozilla/5.0 (Macintosh) Firefox/140.0', ...(cookie ? { Cookie: cookie } : {}) });
  const post = (path: string, body: unknown, cookie = '') => postTo(app, path, body, headers(cookie));
  const get = (path: string, cookie = '') => app.request(path, { headers: headers(cookie) });
  /** The Cookie header after a response: the cookies it set, over those sent before. */
  const jar = (res: Response, before = '') => {
    const values = new Map(before.split('; ').filter(Boolean).map((pair) => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]));
    for (const [name, { value }] of Object.entries(cookies(res))) if (value) values.set(name, value); else values.delete(name);
    return [...values].map(([name, value]) => `${name}=${value}`).join('; ');
  };
  const lastEmail = () => calls.filter((call) => call.type.startsWith('email.')).at(-1);
  const signIn = async () => {
    const res = await post('/auth/password/signin', grace);
    expect(res.status).toBe(200);
    return jar(res);
  };

  beforeAll(async () => {
    // The webhook receiver checks the v1a signature, with the key the Worker publishes; the app lists its API's scopes.
    const keys = webhookKeys(`${ISSUER}/.well-known/webhook-keys.json`, { fetch: ((url: string) => worker.request(url)) as typeof fetch });
    receiver = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', async () => {
        if (req.url === '/scopes') return res.end(JSON.stringify({ scopes: [{ name: 'orders:read', description: 'Read your orders' }] }));
        const body = Buffer.concat(chunks).toString();
        const verified = await verifyWebhook({ keys }, new Headers(req.headers as Record<string, string>), body);
        calls.push({ ...(JSON.parse(body) as WebhookCall), verified });
        res.end();
      });
    });
    const local = await listen(receiver);
    worker = await startWorker({
      databases: ['DB'],
      vars: {
        ...settings,
        DATABASE_URL: 'd1:DB',
        WEBHOOK_URL: `${local}/webhook`,
        WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset,user.signed_up,user.signed_in,user.session_ended',
        API_KEY_SCOPES_URL: `${local}/scopes`,
      },
    });
  }, 60_000);
  afterAll(async () => {
    await worker?.stop();
    receiver?.close();
  });

  it('starts on the first requests, several at once, creates the tables and prints the setup token', async () => {
    const answers = await Promise.all(Array.from({ length: 8 }, () => get('/auth/config')));

    expect(answers.map((res) => res.status)).toEqual(Array(8).fill(200));
    expect(worker.logs().filter((log) => log.includes('No admin yet. This setup token'))).toHaveLength(1);
    store = await openD1Adapter(await worker.database('DB'));
    await setMethods(store, {
      password: { allowAsSignInMethod: true, secondFactor: 'none' },
      passkey: { allowAsSignInMethod: true, secondFactor: 'none' },
      authenticator: { allowAsSignInMethod: false, secondFactor: 'none' },
    });
  });

  it('signs up with e-mail & password, confirms the address, renews the session and signs out', async () => {
    expect((await post('/auth/password/signup', { ...grace, name: 'Grace Hopper', redirectTo: REDIRECT_TO })).status).toBe(202);
    const email = lastEmail();
    expect(email).toMatchObject({ type: 'email.send_verification', verified: true, data: { to: grace.email } });
    const confirmed = await post('/auth/email/verify', { token: linkAndCode(email).token });
    expect(confirmed.status).toBe(200);
    expect(calls.map((call) => call.type)).toEqual(expect.arrayContaining(['user.signed_up', 'user.signed_in']));
    const attributes = cookies(confirmed).madauth_session.attrs;
    expect(attributes).toMatchObject({ httponly: true, secure: true, samesite: 'Lax' });

    // Without the session token, the renewal token brings a new one.
    const renewal = jar(confirmed)
      .split('; ')
      .filter((pair) => pair.startsWith('madauth_renewal='))
      .join('');
    const renewed = await get('/auth/session', renewal);
    expect(renewed.status).toBe(200);
    expect(await renewed.json()).toMatchObject({ user: { email: grace.email, name: 'Grace Hopper' } });
    expect(cookies(renewed).madauth_session.value).toBeTruthy();

    const cookie = jar(renewed, renewal);
    const { sessions } = (await (await get('/auth/sessions', cookie)).json()) as { sessions: Record<string, unknown>[] };
    // From CF-Connecting-IP, without CLIENT_IP_HEADER.
    expect(sessions).toMatchObject([{ browser: 'Firefox', os: 'macOS', ip: '127.0.0.1' }]);

    expect((await post('/auth/logout', {}, cookie)).status).toBe(204);
    expect((await get('/auth/session', cookie.replace(/madauth_session=[^;]+/, ''))).status).toBe(401);
  });

  it('makes and checks the same password hashes as Node', async () => {
    expect((await post('/auth/password/signin', { ...grace, password: 'wrong horse battery' })).status).toBe(401);
    await signIn();
    const user = await store.findOne('user', { emailNormalized: grace.email });
    const account = (await store.findOne('account', { userId: user!.id, key: `password:${user!.id}` }))!;
    expect(await verifyPassword(grace.password, account.secret as string)).toEqual({ ok: true, needsRehash: false });

    await store.update('account', { id: account.id }, { secret: await hashPassword(grace.password) });
    await signIn();
  });

  it('checks the passwords of several users at once', async () => {
    const others = Array.from({ length: 6 }, (_, i) => post('/auth/password/signin', { ...grace, email: `unknown${i}@example.com` }));
    const answers = await Promise.all([post('/auth/password/signin', grace), ...others]);

    expect(answers.map((res) => res.status)).toEqual([200, ...Array(6).fill(401)]);
  });

  it('adds a passkey and signs in with it', async () => {
    const browser = softAuthenticator(APP_ORIGIN);
    const cookie = await signIn();
    const options = await post('/auth/passkey/register/options', {}, cookie);
    expect(options.status).toBe(200);
    const { passkey, response } = browser.create(await options.json());
    expect((await post('/auth/passkey/register/verify', { response, name: 'Laptop' }, jar(options, cookie))).status).toBe(200);

    const challenge = await post('/auth/passkey/signin/options', {});
    const signedIn = await post('/auth/passkey/signin/verify', { response: browser.get(await challenge.json(), passkey) }, jar(challenge));

    expect(signedIn.status).toBe(200);
    expect(await signedIn.json()).toMatchObject({ user: { email: grace.email } });
  });

  it('adds an authenticator app, whose secret is stored encrypted, and asks for its code', async () => {
    const cookie = await signIn();
    const setup = await post('/auth/authenticator/setup', {}, cookie);
    const secret = base32Decode(((await setup.json()) as { secret: string }).secret)!;
    const confirmed = await post('/auth/authenticator/confirm', { code: totp(secret, stepOf(Date.now())) }, jar(setup, cookie));
    expect(confirmed.status).toBe(200);
    await setMethods(store, { password: { allowAsSignInMethod: true, secondFactor: 'optional' }, authenticator: { allowAsSignInMethod: false, secondFactor: 'none' } });

    const first = await post('/auth/password/signin', grace);
    expect(cookies(first).madauth_session?.value).toBeFalsy();
    // The next code: each one works once, and the app's clock may run ahead by one.
    const second = await post('/auth/authenticator/verify', { code: totp(secret, stepOf(Date.now()) + 1) }, jar(first));

    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ user: { email: grace.email } });
  });

  it('reads the scopes of the app: a fetch the runtime accepts', async () => {
    const { scopes } = (await (await get('/auth/api-keys/scopes')).json()) as { scopes: { name: string }[] };

    expect(scopes.map((scope) => scope.name)).toContain('orders:read');
  });
});

describe('createWorker', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  const context = () => {
    const waited: Promise<unknown>[] = [];
    return { waited, waitUntil: (promise: Promise<unknown>) => void waited.push(promise) } satisfies WorkerContext & { waited: Promise<unknown>[] };
  };
  const health = () => new Request(`${ISSUER}/health`);
  const quiet = () => vi.spyOn(console, 'warn').mockImplementation(() => {});

  it('starts once per instance, and again after a start that failed', async () => {
    quiet();
    const store = vi.fn(() => createSqliteAdapter(':memory:'));
    store.mockImplementationOnce(() => {
      throw new Error('not reachable');
    });
    const worker = createWorker({ store });

    await expect(worker.fetch(health(), settings, context())).rejects.toThrow('not reachable');
    const answers = await Promise.all([worker.fetch(health(), settings, context()), worker.fetch(health(), settings, context())]);
    await worker.fetch(health(), settings, context());

    expect(answers.map((res) => res.status)).toEqual([200, 200]);
    expect(store).toHaveBeenCalledTimes(2);
    expect(store).toHaveBeenCalledWith(settings);
  });

  it('starts again when a start never ends, as when Cloudflare ended the request that began it', async () => {
    quiet();
    vi.useFakeTimers({ toFake: ['Date'], now: 1_700_000_000_000 });
    const store = vi.fn<() => StoreAdapter | Promise<StoreAdapter>>(() => createSqliteAdapter(':memory:'));
    store.mockImplementationOnce(() => new Promise(() => {}));
    const worker = createWorker({ store });

    void worker.fetch(health(), settings, context());
    vi.setSystemTime(Date.now() + 31_000);

    expect((await worker.fetch(health(), settings, context())).status).toBe(200);
  });

  it('keeps the request alive until its answer is made, whether or not the browser waits', async () => {
    quiet();
    const worker = createWorker({ store: createSqliteAdapter(':memory:') });
    const ctx = context();

    const response = await worker.fetch(health(), settings, ctx);

    expect(ctx.waited).toHaveLength(2);
    expect(await ctx.waited[1]).toBe(response);
  });

  it('loads settings with `env`, e.g. from the Secrets Store', async () => {
    quiet();
    const { MADAUTH_SIGNING_KEY, ...vars } = settings;
    const bindings = { ...vars, SIGNING_KEY: { get: async () => MADAUTH_SIGNING_KEY } };
    const worker = createWorker({
      store: createSqliteAdapter(':memory:'),
      env: async (b) => ({ ...(b as typeof vars), MADAUTH_SIGNING_KEY: await (b as typeof bindings).SIGNING_KEY.get() }),
    });

    expect((await worker.fetch(health(), bindings, context())).status).toBe(200);
  });

  it('says what does not work on Workers', async () => {
    quiet();
    const start = (env: object) => createWorker().fetch(health(), { ...settings, ...env }, context());

    await expect(start({})).rejects.toThrow(/DATABASE_URL is not set.*DATABASE_URL=d1:<the binding of a D1 database>/);
    await expect(start({ DATABASE_URL: 'postgres://madauth:secret@db/madauth' })).rejects.toThrow(/must be d1:<binding> on Cloudflare Workers, e\.g\. d1:DB, but is "postgres:\/\/db\/madauth"/);
    await expect(start({ DATABASE_URL: 'd1:DB' })).rejects.toThrow(/no D1 database bound as "DB"/);
    await expect(start({ DATABASE_URL: 'd1:DB', DB: 'text' })).rejects.toThrow(/no D1 database bound as "DB"/);
    await expect(start({ MADAUTH_KEY_SERVICE: 'aws-kms', MADAUTH_SIGNING_KEY: undefined })).rejects.toThrow(/aws-kms is not available on Cloudflare Workers/);
    const vault = { MADAUTH_KEY_SERVICE: 'vault-transit', MADAUTH_SIGNING_KEY: undefined, VAULT_ADDR: 'https://vault.example.com' };
    await expect(start({ ...vault, VAULT_KUBERNETES_ROLE: 'madauth' })).rejects.toThrow(/VAULT_KUBERNETES_ROLE is not available on Cloudflare Workers, which have no files: use VAULT_TOKEN/);
    await expect(
      start({ WEBHOOK_URL: 'https://abc.lambda-url.eu-central-1.on.aws/', WEBHOOK_AUTH: 'aws-iam', WEBHOOK_EVENTS: 'user.signed_in' }),
    ).rejects.toThrow(/WEBHOOK_AUTH=aws-iam is not available on Cloudflare Workers/);
  });
});

describe('the Worker in workerd, with its keys in Vault', () => {
  it('publishes the public keys and signs and hashes with Vault', async () => {
    const vault = fakeVault();
    vault.create('auth-example-com', ['signing', 'signing-rsa', 'mac', 'webhook', 'encryption'], Date.now());
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', async () => {
        const answer = await vault.fetch(`http://vault${req.url}`, { method: req.method, headers: req.headers as Record<string, string>, body: Buffer.concat(chunks).toString() || undefined });
        res.writeHead(answer.status).end(await answer.text());
      });
    });
    const { MADAUTH_SIGNING_KEY: _, ...vars } = settings;
    const worker = await startWorker({
      databases: ['DB'],
      vars: { ...vars, MADAUTH_KEY_SERVICE: 'vault-transit', VAULT_ADDR: await listen(server), VAULT_TOKEN: 'token-1', DATABASE_URL: 'd1:DB' },
    });
    try {
      const { keys } = (await (await worker.request(new URL('/.well-known/jwks.json', ISSUER))).json()) as { keys: JWK[] };
      expect(keys.map((key) => key.alg)).toEqual(['ES256', 'RS256']);
      // The setup token's hash.
      expect(vault.requests.some((request) => request.path === 'transit/hmac/madauth-auth-example-com-mac')).toBe(true);
      await setMethods(await openD1Adapter(await worker.database('DB')), { passkey: { allowAsSignInMethod: true, secondFactor: 'none' } });
      const app = { request: (path: string, init?: RequestInit) => worker.request(new URL(path, ISSUER), init) } as Parameters<typeof postTo>[0];
      const options = await postTo(app, '/auth/passkey/signin/options', {});
      expect(options.status).toBe(200);
      const [ceremony] = Object.values(cookies(options));
      expect((await jwtVerify(ceremony!.value, createLocalJWKSet({ keys }))).protectedHeader.kid).toBe(keys[0]!.kid);
    } finally {
      await worker.stop();
      server.close();
    }
  }, 60_000);
});

describe('the template deploy/cloudflare', () => {
  // A path that fails here is new: route it in wrangler.jsonc, list it in "Cloudflare Workers" in docs/server.md, and
  // tell in docs/upgrading.md that a Worker from before needs a route for it.
  it('routes /auth/* and each /.well-known file madAuth serves, and leaves the others to the app', async () => {
    const { routes } = unstable_readConfig({ config: fileURLToPath(new URL('../../../../deploy/cloudflare/wrangler.jsonc', import.meta.url)) });
    const app = createApp(await loadConfig(settings, { store: createSqliteAdapter(':memory:') }));
    const wellKnown = app.routes.map((route) => route.path).filter((path) => path.startsWith('/.well-known'));

    expect(wellKnown).toContain('/.well-known/jwks.json');
    expect(routes?.map((route) => (typeof route === 'string' ? route : route.pattern)).sort()).toEqual(
      ['/auth/*', ...new Set(wellKnown)].map((path) => `example.com${path}`).sort(),
    );
  });
});

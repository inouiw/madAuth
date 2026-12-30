// The Vault key service. Behaviour described in "Vault and OpenBao" in docs/server.md; update the doc when changing it.
import { createPublicKey, verify, type webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { KeyService } from './key-service.js';
import { loadConfig } from './load-config.js';
import { createSqliteAdapter } from './store/sqlite.js';
import { APP_ORIGIN, ISSUER, cookies, passwordApp, post, signUpVerified } from './test/helpers.js';
import { fakeVault, realVault, serverPolicy } from './test/vault.js';
import { readToken, signToken } from './tokens.js';
import { createVaultTransitKeyService, versionsInUse, type TransitKeyKind } from './vault-transit.js';
import { createVault, type VaultAuth } from './vault.js';

// The tests of the last part need a server, and run against each of the two that has an address:
//   docker run --rm -p 8200:8200 hashicorp/vault server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200
//   docker run --rm -p 8210:8200 openbao/openbao server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200
//   VAULT_TEST_ADDR=http://127.0.0.1:8200 OPENBAO_TEST_ADDR=http://127.0.0.1:8210 npm test
// VAULT_TEST_ROOT_TOKEN is the root token of both, by default "root". Each run works in a transit engine of its own.
const servers = [
  { name: 'Vault', address: process.env.VAULT_TEST_ADDR },
  { name: 'OpenBao', address: process.env.OPENBAO_TEST_ADDR },
];
const ROOT_TOKEN = process.env.VAULT_TEST_ROOT_TOKEN ?? 'root';

const DEPLOYMENT = 'auth-example-com';
const ADDRESS = 'https://vault.example.com';
const START = Date.UTC(2026, 11, 1, 12, 0, 0);
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const RETIRE = 31 * DAY;
const ALL: TransitKeyKind[] = ['signing', 'signing-rsa', 'mac', 'webhook', 'encryption'];
const bytes = (text: string) => new TextEncoder().encode(text);

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const at = (now: number) => vi.useFakeTimers({ toFake: ['Date'], now });

/** What makes the key service of a fake Vault: its answer, or the key service itself. */
const make = (vault: ReturnType<typeof fakeVault>, auth: VaultAuth = { token: 'token-1' }, readTextFile = async (_path: string) => '') =>
  createVaultTransitKeyService(createVault({ address: ADDRESS, auth }, { fetch: vault.fetch, readTextFile }), { deployment: DEPLOYMENT, mount: 'transit', retireAfterMs: RETIRE });
async function keyServiceOf(...args: Parameters<typeof make>): Promise<KeyService> {
  const made = await make(...args);
  if ('problem' in made) throw new Error(made.problem);
  return made.keyService;
}
const token = (keys: KeyService) => signToken(keys, ISSUER, 'madauth-test+jwt', { sub: 'usr_1' }, 3600);

/** What every key service in Vault does, on the stand-in and on the real servers. */
async function expectKeyService(keys: KeyService) {
  const [ec, rsa] = await keys.verificationKeys();
  expect(ec).toEqual({ kty: 'EC', crv: 'P-256', x: expect.any(String), y: expect.any(String), alg: 'ES256', use: 'sig', kid: expect.any(String) });
  expect(rsa).toEqual({ kty: 'RSA', n: expect.any(String), e: 'AQAB', alg: 'RS256', use: 'sig', kid: expect.any(String) });
  const jwt = await token(keys);
  expect(decodeProtectedHeader(jwt)).toMatchObject({ alg: 'ES256', kid: ec!.kid });
  // A backend verifies with the published key alone.
  expect((await jwtVerify(jwt, createLocalJWKSet({ keys: [ec!] }))).payload.sub).toBe('usr_1');
  const idToken = await signToken(keys, ISSUER, 'JWT', { sub: 'usr_1' }, 60, 'RS256');
  expect((await jwtVerify(idToken, createLocalJWKSet({ keys: [rsa!] }), { algorithms: ['RS256'] })).payload.sub).toBe('usr_1');

  const hash = await keys.mac(bytes('123456'));
  expect(hash).toHaveLength(32);
  expect(await keys.macs(bytes('123456'))).toEqual([hash]);

  const stored = await keys.encrypt('authenticator-secret', bytes('a secret'));
  expect(stored).toMatch(/^vault:v1:/);
  expect(await keys.decrypt('authenticator-secret', stored)).toEqual({ plaintext: bytes('a secret'), current: true });
  // Bound to its purpose; what another key service stored, or nobody did, reads as nothing.
  expect(await keys.decrypt('provider-token', stored)).toBeNull();
  for (const other of ['v1.aaaa.bbbb.cccc', 'kms1.aaaa', stored.replace('vault:v1:', 'vault:v9:')]) expect(await keys.decrypt('authenticator-secret', other)).toBeNull();

  const [webhook] = await keys.webhookKeys!();
  expect(webhook).toEqual({ kty: 'OKP', crv: 'Ed25519', x: expect.any(String), alg: 'Ed25519', use: 'sig', kid: expect.any(String) });
  // Longer than what AWS KMS signs.
  const content = bytes(`msg_1.1700000000.{"pad":"${'x'.repeat(8000)}"}`);
  const signed = await keys.signWebhook!(content);
  if ('problem' in signed) throw new Error(signed.problem);
  expect(verify(null, content, createPublicKey({ key: webhook as webcrypto.JsonWebKey, format: 'jwk' }), signed.signature)).toBe(true);
}

describe('the Vault key service', () => {
  it('VT1: signs, hashes and encrypts with the keys of its deployment', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    await expectKeyService(await keyServiceOf(vault));
    // Never to where a redirect points, and marked for Vault Agent's protection against request forgery.
    expect(vault.requests.every((request) => request.redirect === 'manual' && request.headers.get('x-vault-request') === 'true')).toBe(true);
  });

  it('VT2: says which keys are missing or of the wrong type; the RS256 and webhook keys are optional', async () => {
    const vault = fakeVault();
    expect(await make(vault)).toEqual({
      problem: `the transit engine at "transit" lacks the keys madauth-${DEPLOYMENT}-signing (ecdsa-p256), madauth-${DEPLOYMENT}-mac (aes256-gcm96), madauth-${DEPLOYMENT}-encryption (aes256-gcm96): an admin creates them once`,
    });
    vault.create(DEPLOYMENT, ['signing', 'mac', 'encryption'], START);
    const keys = await keyServiceOf(vault);
    expect((await keys.verificationKeys()).map((key) => key.alg)).toEqual(['ES256']);
    expect(await keys.webhookKeys!()).toEqual([]);
    expect(await keys.signWebhook!(bytes('x'))).toEqual({ problem: `Vault has no key madauth-${DEPLOYMENT}-webhook` });
    vault.keys.get(`madauth-${DEPLOYMENT}-signing`)!.type = 'ecdsa-p384';
    expect(await make(vault)).toEqual({ problem: `the key madauth-${DEPLOYMENT}-signing is of the type ecdsa-p384, but must be ecdsa-p256` });
  });

  it('VT3: a madAuth server on Vault signs in, with a session it signs and codes it hashes', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    const made = passwordApp({ keyService: await keyServiceOf(vault) });
    const session = await signUpVerified(made.app, made.hook);
    expect((await made.app.request('/auth/session', { headers: { Cookie: `madauth_session=${session}` } })).status).toBe(200);
    const signedIn = await post(made.app, '/auth/password/signin', { email: 'grace@example.com', password: 'correct horse battery' });
    expect(cookies(signedIn).madauth_session).toBeDefined();
  });
});

describe('rotation in Vault', () => {
  it('VR1: versionsInUse: the newest version two hours old signs, and an old one retires', () => {
    const versions = (...madeAt: number[]) => madeAt.map((time, i) => ({ version: i + 1, madeAt: time }));
    const inUse = (list: ReturnType<typeof versions>, now: number) => versionsInUse(list, now, RETIRE).map((v) => v.version);
    expect(inUse([], START)).toEqual([]);
    // A new deployment signs at once, also when its key was rotated right away.
    expect(inUse(versions(START), START)).toEqual([1]);
    expect(inUse(versions(START, START + HOUR), START + HOUR)).toEqual([1, 2]);
    expect(inUse(versions(START, START + HOUR), START + 3 * HOUR - 1)).toEqual([1, 2]);
    expect(inUse(versions(START, START + HOUR), START + 3 * HOUR)).toEqual([2, 1]);
    // Retired once the next one has signed for that long.
    expect(inUse(versions(START, START + DAY), START + DAY + 2 * HOUR + RETIRE - 1)).toEqual([2, 1]);
    expect(inUse(versions(START, START + DAY), START + DAY + 2 * HOUR + RETIRE)).toEqual([2]);
    expect(inUse(versions(START, START + DAY, START + 90 * DAY), START + 90 * DAY)).toEqual([2, 3]);
  });

  it('VR2: a running server publishes a new version, signs with it two hours later, and accepts the old one until its sessions have expired', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START - DAY);
    const keys = await keyServiceOf(vault);
    const [first] = await keys.verificationKeys();
    const old = await token(keys);
    const oldHash = await keys.mac(bytes('code'));
    const oldSecret = await keys.encrypt('authenticator-secret', bytes('s'));

    for (const kind of ALL) vault.rotate(DEPLOYMENT, kind, START);
    expect((await keys.verificationKeys()).filter((key) => key.alg === 'ES256')).toHaveLength(1);
    at(START + 5 * 60_000);
    expect((await keys.verificationKeys()).filter((key) => key.alg === 'ES256')).toHaveLength(2);
    expect(decodeProtectedHeader(await token(keys)).kid).toBe(first!.kid);
    expect(await keys.mac(bytes('code'))).toEqual(oldHash);
    // The encryption key's new version is used at once: Vault opens both.
    expect(await keys.encrypt('authenticator-secret', bytes('s'))).toMatch(/^vault:v2:/);
    expect(await keys.decrypt('authenticator-secret', oldSecret)).toEqual({ plaintext: bytes('s'), current: false });

    at(START + 2 * HOUR);
    const [second] = await keys.verificationKeys();
    expect(second!.kid).not.toBe(first!.kid);
    expect(decodeProtectedHeader(await token(keys)).kid).toBe(second!.kid);
    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', old, { allowExpired: true })).toMatchObject({ sub: 'usr_1' });
    const hashes = await keys.macs(bytes('code'));
    expect(hashes).toHaveLength(2);
    expect(hashes[1]).toEqual(oldHash);
    expect(await keys.webhookKeys!()).toHaveLength(2);

    at(START + 2 * HOUR + DAY);
    expect(await keys.webhookKeys!()).toHaveLength(1);
    at(START + 2 * HOUR + RETIRE);
    expect((await keys.verificationKeys()).map((key) => key.alg)).toEqual(['ES256', 'RS256']);
    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', old, { allowExpired: true })).toBeNull();
    // Recovery codes may be years old.
    expect(await keys.macs(bytes('code'))).toHaveLength(2);
  });

  it('VR3: after a leak, only the version an admin leaves is used, at once; a refused version is noticed before five minutes', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START - DAY);
    const keys = await keyServiceOf(vault);
    const old = await token(keys);
    vault.rotate(DEPLOYMENT, 'signing', START);
    vault.keys.get(`madauth-${DEPLOYMENT}-signing`)!.minDecryption = 2;

    at(START + 20_000);
    await expect(token(keys)).rejects.toThrow(/no such key version/);
    const next = await token(keys);
    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', next)).toMatchObject({ sub: 'usr_1' });
    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', old)).toBeNull();
  });
});

describe('Vault not answering, and its tokens', () => {
  const sealed = () => new Response(JSON.stringify({ errors: ['Vault is sealed'] }), { status: 503 });

  it('VA1: does not start on a sealed or unreachable Vault, and says why', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    vault.intercept(sealed);
    expect(await make(vault)).toEqual({ problem: `${ADDRESS} answered 503 for auth/token/lookup-self (Vault is sealed)` });
    expect(vault.requests).toHaveLength(2); // tried again once
    vault.intercept(() => Object.assign(new TypeError('fetch failed'), { cause: new Error('connect ECONNREFUSED') }));
    expect(await make(vault)).toEqual({ problem: `${ADDRESS} could not be reached (connect ECONNREFUSED)` });
    vault.requests.length = 0;
    vault.intercept(() => new DOMException('timed out', 'TimeoutError') as unknown as Error);
    expect(await make(vault)).toEqual({ problem: `${ADDRESS} did not answer within 5 seconds` });
    expect(vault.requests).toHaveLength(1); // waited long enough
    vault.intercept(() => new Response(null, { status: 307, headers: { Location: 'https://elsewhere.example' } }));
    expect(await make(vault)).toEqual({ problem: expect.stringContaining('redirects') });
  });

  it('VA2: a running server goes on verifying while Vault is sealed, signs nothing, and signs again after', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START - DAY);
    const keys = await keyServiceOf(vault);
    const session = await token(keys);
    const stored = await keys.encrypt('provider-secret', bytes('s'));
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    vault.intercept(sealed);
    at(START + 6 * 60_000);

    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', session)).toMatchObject({ sub: 'usr_1' });
    expect(errors).toHaveBeenCalledWith(expect.stringMatching(/Could not read the keys in Vault again, so the ones read before stay: .*Vault is sealed/));
    await expect(token(keys)).rejects.toThrow(/Vault is sealed/);
    // Not "no such value": an authenticator app must not look removed because Vault is away.
    await expect(keys.decrypt('provider-secret', stored)).rejects.toThrow(/Vault is sealed/);
    expect(await keys.signWebhook!(bytes('x'))).toEqual({ problem: expect.stringContaining('Vault is sealed') });

    // One failure that passes is not noticed.
    let failures = 1;
    vault.intercept(() => (failures-- > 0 ? sealed() : undefined));
    expect(await readToken(keys, ISSUER, 'madauth-test+jwt', await token(keys))).toMatchObject({ sub: 'usr_1' });
  });

  it('VA3: VAULT_TOKEN is renewed at half its time, and kept when a renewal fails', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    vault.tokens.set('periodic', { ttl: 3600, renewable: true });
    const keys = await keyServiceOf(vault, { token: 'periodic' });
    const renewals = () => vault.requests.filter((request) => request.path === 'auth/token/renew-self').length;
    await token(keys);
    expect(renewals()).toBe(0);
    at(START + HOUR / 2);
    await Promise.all([token(keys), token(keys)]);
    expect(renewals()).toBe(1);

    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    vault.intercept((request) => (request.path === 'auth/token/renew-self' ? new Response('{}', { status: 500 }) : undefined));
    at(START + HOUR);
    await token(keys);
    expect(errors).toHaveBeenCalledWith(expect.stringMatching(/VAULT_TOKEN could not be renewed: .* valid for 30 more minutes/));
    at(START + 2 * HOUR);
    await expect(token(keys)).rejects.toThrow(/VAULT_TOKEN could not be renewed/);
    // The log and the errors never contain the token.
    expect(JSON.stringify(errors.mock.calls)).not.toContain('periodic');
  });

  it('VA4: says when VAULT_TOKEN is refused or will end', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    expect(await make(vault, { token: 'wrong' })).toEqual({ problem: `VAULT_TOKEN is not accepted: ${ADDRESS} answered 403 for auth/token/lookup-self (permission denied)` });
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vault.tokens.set('short', { ttl: 600, renewable: false });
    await keyServiceOf(vault, { token: 'short' });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining("VAULT_TOKEN can't be renewed and expires in 10 minutes"));
  });

  it('VA7: takes nothing for an answer of Vault that is none, e.g. the page of a proxy', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START - DAY);
    vault.tokens.set('periodic', { ttl: 3600, renewable: true });
    const keys = await keyServiceOf(vault, { token: 'periodic' });
    const stored = await keys.encrypt('provider-secret', bytes('s'));
    // An empty hash would equal that of every other code, and a secret stored as nothing would be lost.
    for (const page of ['<html>Maintenance</html>', '{}', '{"data":{"hmac":"","ciphertext":null}}']) {
      vault.intercept(() => new Response(page));
      await expect(keys.mac(bytes('123456'))).rejects.toThrow(/not as Vault does|has no hmac/);
      await expect(keys.encrypt('provider-secret', bytes('s'))).rejects.toThrow(/not as Vault does|has no ciphertext/);
      await expect(keys.decrypt('provider-secret', stored)).rejects.toThrow(/not as Vault does|has no plaintext/);
      await expect(token(keys)).rejects.toThrow(/not as Vault does|has no signature/);
      await expect(keys.signWebhook!(bytes('x')).then((signed) => 'problem' in signed && Promise.reject(new Error(signed.problem)))).rejects.toThrow(/not as Vault does|has no signature/);
    }
    // Nor for a renewal: the next one is tried soon.
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    vault.intercept((request) => (request.path === 'auth/token/renew-self' ? new Response('{}') : undefined));
    at(START + HOUR / 2);
    await token(keys);
    expect(errors).toHaveBeenCalledWith(expect.stringContaining('did not say for how long'));
    vault.intercept(undefined);
    at(START + HOUR / 2 + 60_000);
    vault.requests.length = 0;
    await token(keys);
    expect(vault.requests.map((request) => request.path)).toContain('auth/token/renew-self');
  });

  it('VA8: a restart does not put the renewal off: a token with less than half of its period left is renewed at its next use', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    vault.tokens.set('periodic', { ttl: 1000, period: 3600, renewable: true });
    await token(await keyServiceOf(vault, { token: 'periodic' }));
    expect(vault.requests.filter((request) => request.path === 'auth/token/renew-self')).toHaveLength(1);
  });

  it('VA9: a token that no header can hold is refused without being shown', async () => {
    const vault = fakeVault();
    for (const auth of [{ token: 'hvs.SECRET\nline2' }, { tokenFile: '/vault/token' }]) {
      const made = await make(vault, auth, async () => 'hvs.SECRET\nline2');
      expect(made).toEqual({ problem: expect.stringMatching(/VAULT_TOKEN has a space|more than a token/) });
      expect(JSON.stringify(made)).not.toContain('SECRET');
    }
    expect(vault.requests).toEqual([]);
  });

  it('VA5: VAULT_TOKEN_FILE is read for every call, so a new token in it is used at once', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    let content = 'token-1\n';
    const keys = await keyServiceOf(vault, { tokenFile: '/vault/token' }, async () => content);
    vault.tokens.delete('token-1');
    vault.tokens.set('token-2', { ttl: 60, renewable: true });
    content = 'token-2\n';
    expect(await token(keys)).toBeDefined();
    expect(await make(vault, { tokenFile: '/vault/token' }, async () => '')).toEqual({ problem: 'the token file /vault/token is empty' });
    expect(await make(vault, { tokenFile: '/vault/token' }, () => Promise.reject(new Error('ENOENT')))).toEqual({ problem: 'the token file could not be read: ENOENT' });
  });

  it('VA6: the Kubernetes role logs in with the service account token, and again when the Vault token ends or is revoked', async () => {
    at(START);
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    const paths: string[] = [];
    const keys = await keyServiceOf(vault, { kubernetesRole: 'madauth', mount: 'kubernetes' }, async (path) => (paths.push(path), 'the-jwt'));
    const logins = () => vault.requests.filter((request) => request.path === 'auth/kubernetes/login');
    expect(logins()).toHaveLength(1);
    expect(logins()[0]!.body).toEqual({ role: 'madauth', jwt: 'the-jwt' });
    expect(paths).toEqual(['/var/run/secrets/kubernetes.io/serviceaccount/token']);
    at(START + HOUR / 2);
    await token(keys);
    expect(logins()).toHaveLength(2);
    vault.tokens.delete('login-2');
    at(START + HOUR / 2 + 2 * 60_000);
    // Calls at the same time are refused together, and all go on with one new login.
    await Promise.all([token(keys), token(keys), keys.mac(bytes('code'))]);
    expect(logins()).toHaveLength(3);
  });
});

describe('MADAUTH_KEY_SERVICE=vault-transit', () => {
  const env = { MADAUTH_ISSUER: ISSUER, MADAUTH_KEY_SERVICE: 'vault-transit', ALLOWED_ORIGINS: APP_ORIGIN, VAULT_ADDR: `${ADDRESS}/`, VAULT_TOKEN: 'token-1' };
  const load = (overrides: Record<string, string | undefined> = {}) => loadConfig({ ...env, ...overrides }, { store: createSqliteAdapter(':memory:') });

  it('VC1: reads the variables, and sends the namespace', async () => {
    const vault = fakeVault();
    vault.create(DEPLOYMENT, ALL, START);
    vi.stubGlobal('fetch', vault.fetch);
    const { keyService } = await load({ VAULT_NAMESPACE: 'team-a' });
    expect(await token(keyService)).toBeDefined();
    expect(vault.requests.every((request) => request.headers.get('x-vault-namespace') === 'team-a')).toBe(true);
    await expect(load({ VAULT_TRANSIT_MOUNT: '/other/' })).rejects.toThrow(/MADAUTH_KEY_SERVICE=vault-transit: the transit engine at "other" lacks the keys/);
  });

  it('VC2: refuses a configuration that is unsafe or unclear', async () => {
    await expect(load({ MADAUTH_SIGNING_KEY: '{}' })).rejects.toThrow(/MADAUTH_SIGNING_KEY is set, but with MADAUTH_KEY_SERVICE=vault-transit the keys are in Vault/);
    await expect(load({ VAULT_ADDR: undefined })).rejects.toThrow(/needs VAULT_ADDR/);
    await expect(load({ VAULT_ADDR: 'http://vault.internal:8200' })).rejects.toThrow(/VAULT_ADDR must be an https URL \(http only for localhost\)/);
    await expect(load({ VAULT_TOKEN: undefined })).rejects.toThrow(/needs one of VAULT_TOKEN, VAULT_TOKEN_FILE and VAULT_KUBERNETES_ROLE, but none is set/);
    await expect(load({ VAULT_KUBERNETES_ROLE: 'madauth' })).rejects.toThrow(/but VAULT_TOKEN and VAULT_KUBERNETES_ROLE are set/);
    await expect(load({ VAULT_TRANSIT_MOUNT: '../sys' })).rejects.toThrow(/VAULT_TRANSIT_MOUNT must be the path of a mount/);
  });

  it('VC3: docs/server.md has the policy the tests run with', () => {
    const docs = readFileSync(new URL('../../../docs/server.md', import.meta.url), 'utf8');
    expect(docs).toContain(serverPolicy('<deployment>'));
  });
});

for (const { name, address } of servers) {
  describe.skipIf(!address)(`the Vault key service on ${name}`, () => {
    const admin = realVault(address ?? '', ROOT_TOKEN);
    const mount = `madauth-test-${Date.now()}`;
    let env: Record<string, string>;
    const load = async () => (await loadConfig(env, { store: createSqliteAdapter(':memory:') })).keyService;
    const key = (kind: TransitKeyKind) => `${mount}/keys/madauth-${DEPLOYMENT}-${kind}`;

    beforeAll(async () => {
      await admin.create(DEPLOYMENT, mount, ALL);
      const serverToken = await admin.serverToken(DEPLOYMENT, mount);
      env = { MADAUTH_ISSUER: ISSUER, MADAUTH_KEY_SERVICE: 'vault-transit', ALLOWED_ORIGINS: APP_ORIGIN, VAULT_ADDR: address!, VAULT_TOKEN: serverToken, VAULT_TRANSIT_MOUNT: mount };
    });
    afterAll(() => admin.drop(mount));

    it('signs, hashes and encrypts, with the policy of the docs alone', async () => {
      await expectKeyService(await load());
    });

    it("the server's token can't create, rotate, change or export a key", async () => {
      const server = realVault(address!, env.VAULT_TOKEN!);
      await expect(server.call('POST', `${mount}/keys/another`, { type: 'ecdsa-p256' })).rejects.toThrow(/403/);
      await expect(server.call('POST', `${key('signing')}/rotate`)).rejects.toThrow(/403/);
      await expect(server.call('POST', `${key('signing')}/config`, { exportable: true })).rejects.toThrow(/403/);
      await expect(server.call('GET', `${mount}/export/signing-key/madauth-${DEPLOYMENT}-signing`)).rejects.toThrow(/403/);
      await expect(server.call('POST', `${mount}/encrypt/another`, { plaintext: 'AA==' })).rejects.toThrow(/403/);
    });

    it('a rotation publishes the new version; the old one signs on, and an admin can take it away', async () => {
      const before = await load();
      const old = await token(before);
      const stored = await before.encrypt('provider-token', bytes('s'));
      const hash = await before.mac(bytes('code'));
      for (const kind of ALL) await admin.call('POST', `${key(kind)}/rotate`);

      const after = await load();
      expect((await after.verificationKeys()).map((k) => k.alg)).toEqual(['ES256', 'ES256', 'RS256', 'RS256']);
      expect(await readToken(after, ISSUER, 'madauth-test+jwt', old)).toMatchObject({ sub: 'usr_1' });
      expect(decodeProtectedHeader(await token(after)).kid).toBe(decodeProtectedHeader(old).kid);
      expect(await after.decrypt('provider-token', stored)).toEqual({ plaintext: bytes('s'), current: false });
      expect(await after.encrypt('provider-token', bytes('s'))).toMatch(/^vault:v2:/);
      expect((await after.macs(bytes('code')))[0]).toEqual(hash);
      expect(await after.macs(bytes('code'))).toHaveLength(2);

      for (const kind of ALL) await admin.call('POST', `${key(kind)}/config`, { min_decryption_version: 2 });
      const left = await load();
      expect(await left.verificationKeys()).toHaveLength(2);
      expect(await readToken(left, ISSUER, 'madauth-test+jwt', old)).toBeNull();
      expect(await readToken(left, ISSUER, 'madauth-test+jwt', await token(left))).toMatchObject({ sub: 'usr_1' });
      expect(await left.decrypt('provider-token', stored)).toBeNull();
      expect(await left.macs(bytes('code'))).toHaveLength(1);
    });
  });
}

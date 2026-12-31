// Enterprise connections: a company's identity provider, trusted for the company's e-mail domains and nothing else.
// The rules are in docs/enterprise-security.md; update it when you change one.
import { decodeJwt } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addressForms, connectionFor, connectionIssuerProblem, emailDomain, inDomains, normalizeDomain, parseDomains } from './enterprise.js';
import { MAX_CONNECTIONS, MAX_PROVIDERS, Providers, parseProviderFields, type StoredProvider } from './providers.js';
import { Settings } from './settings.js';
import { createSqliteAdapter } from './store/sqlite.js';
import { APP_ORIGIN, REDIRECT_TO, cookies, keyService, passwordApp, post, setClaims, signUpVerified } from './test/helpers.js';
import { fakeOidcProvider, type FakeOidcOptions, type FakeOidcProvider, type FakeSignIn } from './test/oidc.js';
import { Users, methodOf } from './users.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const ON = { allowAsSignInMethod: true, secondFactor: 'none' } as const;
const CONNECTION = { kind: 'oidc', id: 'acme', name: 'Acme', clientId: 'madauth-client', clientSecret: 'madauth-client-secret', domains: 'acme.com acme.de' };
const PASSWORD = 'correct horse battery';

/** A server with an admin, Ada, whose OpenID Connect requests go to `idps`. */
async function withAdmin(...idps: FakeOidcProvider[]) {
  vi.useFakeTimers({ toFake: ['Date'], now: 1_700_000_000_000 });
  const oidcFetch = (async (url: string, init?: RequestInit) => {
    const idp = idps.find(({ issuer }) => String(url).startsWith(`${issuer}/`));
    return idp ? idp.fetch(url, init) : new Response('not found', { status: 404 });
  }) as typeof fetch;
  const made = passwordApp({ google: undefined, oidcFetch });
  const cookie = `madauth_session=${await signUpVerified(made.app, made.hook, 'ada@example.com', 'the admins own password')}`;
  await setClaims(made.store, 'ada@example.com', { roles: ['admin'] });
  const call = (path: string, body: unknown) => post(made.app, `/auth/admin/${path}`, body, { Cookie: cookie }).then((res) => res.json() as Promise<Record<string, any>>);
  return { ...made, cookie, users: new Users(made.store), call };
}
type Made = Awaited<ReturnType<typeof withAdmin>>;

/** The same with the connection `acme` for acme.com and acme.de, on, next to e-mail & password. */
async function withAcme(extra: Record<string, unknown> = {}, options: FakeOidcOptions = {}, secondFactor: 'none' | 'optional' | 'required' = 'none') {
  const idp = await fakeOidcProvider(options);
  const made = await withAdmin(idp);
  expect((await made.call('providers/add', { ...CONNECTION, issuer: idp.issuer, ...extra })).provider).toBeDefined();
  const app = secondFactor === 'none' ? {} : { authenticator: { allowAsSignInMethod: false, secondFactor: 'none' } };
  expect((await made.call('settings/set', { methods: { password: ON, acme: { ...ON, secondFactor }, ...app } })).methods.acme).toMatchObject({ enabled: true });
  return { ...made, idp };
}
type WithAcme = Awaited<ReturnType<typeof withAcme>>;

const RETURN = `return_to=${encodeURIComponent(`${APP_ORIGIN}/page`)}`;

/** The sign-in as a browser makes it: start (with `query`), the provider's page, and back; `change` alters the callback's query. */
async function signIn(made: WithAcme, signedIn: FakeSignIn, { query = RETURN, change = (q: string) => q, cookie = '' } = {}) {
  const start = await made.app.request(`/auth/providers/acme/start?${query}`, { headers: cookie ? { Cookie: cookie } : {} });
  expect(start.status).toBe(302);
  const authorize = start.headers.get('location')!;
  const state = `madauth_oauth=${cookies(start).madauth_oauth!.value}`;
  const callback = await made.app.request(`/auth/providers/acme/callback?${change(made.idp.approve(authorize, signedIn))}`, { headers: { Cookie: state } });
  const session = cookies(callback).madauth_session?.value;
  return { authorize: new URL(authorize), location: callback.headers.get('location')!, session, claims: session ? decodeJwt(session) : null };
}

const errorOf = (location: string) => new URLSearchParams(new URL(location).hash.slice(1)).get('madauth_error');
const linus = (claims: Record<string, unknown> = {}): FakeSignIn => ({ idToken: { sub: 'u-1', email: 'linus@acme.com', name: 'Linus', ...claims } });

describe('domains', () => {
  it('EC1: are compared whole, in lower case and Punycode', () => {
    expect(normalizeDomain('ACME.com')).toBe('acme.com');
    expect(normalizeDomain('München.example')).toBe('xn--mnchen-3ya.example');
    for (const none of ['', 'acme', 'acme.com.', '.acme.com', 'acme..com', '@acme.com', 'https://acme.com', 'acme.com/x', 'acme.com:443', 'acme.com?x', 'acme.com#x', 'a b.com', '127.0.0.1', '[::1]', '0x7f.1', '*.acme.com', '-acme.com', 'acme_.com', `${'a'.repeat(64)}.com`]) {
      expect(normalizeDomain(none), none).toBeNull();
    }
    expect(emailDomain('Linus@ACME.com')).toBe('acme.com');
    for (const none of ['acme.com', '@acme.com', 'a@b@acme.com', 'linus@']) expect(emailDomain(none), none).toBeNull();

    const domains = ['acme.com', 'xn--mnchen-3ya.example'];
    for (const inside of ['linus@acme.com', 'LINUS@ACME.COM', 'a@münchen.example', 'a@MÜNCHEN.example', 'a@xn--mnchen-3ya.example']) expect(inDomains(inside, domains), inside).toBe(true);
    // No subdomain, no longer or shorter name, no look-alike (Cyrillic а).
    for (const outside of ['a@mail.acme.com', 'a@notacme.com', 'a@acme.com.evil.com', 'a@acme.co', 'a@evil.com', 'a@аcme.com', 'acme.com', '']) expect(inDomains(outside, domains), outside).toBe(false);
  });

  it('EC2: an admin gives 1 to 20 of them, none of a public mail service', () => {
    expect(parseDomains('acme.com, ACME.com  acme.de')).toEqual({ domains: ['acme.com', 'acme.de'] });
    expect(parseDomains(['acme.com'])).toEqual({ domains: ['acme.com'] });
    for (const wrong of ['', [], null, 5, [5], 'acme', 'linus@acme.com', 'gmail.com', 'acme.com GMX.de', Array.from({ length: 21 }, (_, i) => `d${i}.com`)]) {
      expect(parseDomains(wrong), JSON.stringify(wrong)).toHaveProperty('problem');
    }
  });

  it('EC3: name the connection of an address', () => {
    const provider = (id: string, domains?: string[]) => ({ id, kind: 'oidc', domains }) as StoredProvider;
    const all = [provider('gitlab'), provider('acme', ['acme.com']), provider('beta', ['beta.com', 'mail.acme.com'])];
    expect(connectionFor(all, 'a@Acme.com')?.id).toBe('acme');
    expect(connectionFor(all, 'a@mail.acme.com')?.id).toBe('beta');
    expect(connectionFor(all, 'a@example.com')).toBeUndefined();
  });
});

describe('what an admin sends for a connection', () => {
  const fields = { name: 'Acme', clientId: 'abc', clientSecret: 's', issuer: 'https://idp.acme.com', domains: 'acme.com' };

  it('EC4: its domains and signUp, and nothing that would trust it further', () => {
    expect(parseProviderFields('oidc', { ...fields, signUp: false }, true)).toMatchObject({ domains: ['acme.com'], signUp: false });
    for (const wrong of [{ domains: 'gmail.com' }, { domains: '' }, { signUp: 'no' }, { trustEmail: true }, { preset: 'gitlab', issuer: 'https://gitlab.acme.com' }]) {
      expect(parseProviderFields('oidc', { ...fields, ...wrong }, true), JSON.stringify(wrong)).toMatchObject({ error: 'invalid_provider' });
    }
    // A plain provider has neither, and doesn't become a connection.
    expect(parseProviderFields('oidc', { ...fields, domains: undefined, signUp: true }, true)).toMatchObject({ error: 'invalid_provider' });
    expect(parseProviderFields('oidc', { domains: 'acme.com' }, false, { issuer: fields.issuer })).toMatchObject({ error: 'invalid_provider', message: expect.stringContaining('remove this one') });
    expect(parseProviderFields('github', { clientId: 'Ov23li', clientSecret: 's', domains: 'acme.com' }, true)).toMatchObject({ error: 'invalid_provider' });
    // A connection keeps at least one domain.
    const current = { issuer: fields.issuer, domains: ['acme.com'] };
    expect(parseProviderFields('oidc', { domains: 'acme.de', signUp: false }, false, current)).toEqual({ domains: ['acme.de'], signUp: false });
    for (const none of ['', [], null]) expect(parseProviderFields('oidc', { domains: none }, false, current)).toMatchObject({ error: 'invalid_provider' });
    expect(parseProviderFields('oidc', { trustEmail: true }, false, current)).toMatchObject({ error: 'invalid_provider' });
  });

  it("EC5: an issuer where anyone has an account, or every Microsoft tenant, is no company's", () => {
    const tenant = '11111111-2222-3333-4444-555555555555';
    for (const fine of ['https://idp.acme.com', 'https://accounts.google.com', `https://login.microsoftonline.com/${tenant}/v2.0`, `https://sts.windows.net/${tenant}/`]) expect(connectionIssuerProblem(fine), fine).toBeNull();
    for (const shared of ['common', 'organizations', 'consumers', '{tenantid}', '9188040d-6c67-4c5b-b112-36a304b66dad']) {
      expect(connectionIssuerProblem(`https://login.microsoftonline.com/${shared}/v2.0`), shared).toContain('own tenant');
    }
    expect(connectionIssuerProblem('https://appleid.apple.com')).toContain('Anyone');
    for (const issuer of ['https://gitlab.com', 'https://www.linkedin.com/oauth', 'https://slack.com']) expect(parseProviderFields('oidc', { ...fields, issuer }, true), issuer).toMatchObject({ error: 'invalid_provider' });
  });
});

describe('admins manage connections', () => {
  it('EC6: a domain belongs to one connection, and the answers have the domains and the start link', async () => {
    const [acme, beta] = [await fakeOidcProvider(), await fakeOidcProvider({ issuer: 'https://idp.beta.com' })];
    const made = await withAdmin(acme, beta);
    expect((await made.call('providers/add', { ...CONNECTION, issuer: acme.issuer })).provider).toMatchObject({
      id: 'acme',
      domains: ['acme.com', 'acme.de'],
      signUp: true,
      trustEmail: false,
      startUrl: 'https://auth.example.com/auth/providers/acme/start',
    });
    const other = { ...CONNECTION, id: 'beta', name: 'Beta', issuer: beta.issuer };
    // Refused, it doesn't bind the id to its issuer: the next one has another.
    expect(await made.call('providers/add', { ...other, issuer: acme.issuer, domains: 'beta.com ACME.de' })).toEqual({ error: 'invalid_provider', message: expect.stringContaining('"acme" has the domain "acme.de"') });
    expect((await made.call('providers/add', { ...other, domains: 'beta.com' })).provider).toMatchObject({ domains: ['beta.com'] });
    expect(await made.call('providers/update', { id: 'beta', domains: 'beta.com acme.com' })).toMatchObject({ error: 'invalid_provider' });
    // Its own domains are no conflict, and one given up is free.
    expect((await made.call('providers/update', { id: 'acme', domains: 'acme.com', signUp: false })).provider).toMatchObject({ domains: ['acme.com'], signUp: false });
    expect((await made.call('providers/update', { id: 'beta', domains: 'beta.com acme.de' })).provider).toMatchObject({ domains: ['beta.com', 'acme.de'] });
    // The secret is stored encrypted, as every provider's, and never answered.
    const stored = JSON.stringify(await new Settings(made.store).get('providers'));
    expect(stored).toContain('acme.de');
    expect(stored).not.toContain('madauth-client-secret');
    expect(JSON.stringify(await made.call('providers/list', {}))).not.toContain('madauth-client-secret');
    expect(made.hook.calls.filter((c) => c.type === 'provider.changed').at(-1)!.data.provider.domains).toEqual(['beta.com', 'acme.de']);
  });

  it('EC7: connections and the other providers are counted apart', async () => {
    const providers = new Providers(new Settings(createSqliteAdapter(':memory:')), keyService);
    const add = (id: string, domains?: string[]) =>
      providers.add('oidc', id, { name: id, clientId: 'c', clientSecret: 's', issuer: 'https://idp.example.com', ...(domains ? { domains } : {}) }, null);
    for (let i = 0; i < MAX_PROVIDERS; i++) expect(await add(`plain-${i}`)).toHaveProperty('provider');
    expect(await add('one-more')).toEqual({ error: 'too_many_providers' });
    for (let i = 0; i < MAX_CONNECTIONS; i++) expect(await add(`company-${i}`, [`company-${i}.com`])).toHaveProperty('provider');
    expect(await add('company-more', ['more.com'])).toEqual({ error: 'too_many_providers' });
  });
});

describe('the public settings', () => {
  it('EC8: say that there is a connection, never which; without one they are as before', async () => {
    const made = await withAcme();
    const config = async () => (await (await made.app.request('/auth/config')).json()) as Record<string, unknown>;
    const now = await config();
    expect(now).toMatchObject({ sso: true, providers: [] });
    expect(JSON.stringify(now).toLowerCase()).not.toContain('acme');
    await made.call('settings/set', { methods: { password: ON } });
    expect(await config()).not.toHaveProperty('sso');
  });

  it('EC9: finding a connection takes the domain only: it answers the same with and without a user', async () => {
    const made = await withAcme();
    await signUpVerified(made.app, made.hook, 'known@acme.com');
    await signUpVerified(made.app, made.hook, 'known@example.com');
    const find = async (email: unknown) => {
      const res = await post(made.app, '/auth/sso/find', { email });
      return { status: res.status, body: await res.json(), hint: cookies(res).madauth_login_hint };
    };
    const [known, unknown] = [await find('known@acme.com'), await find('nobody@ACME.com')];
    expect(known.body).toEqual({ connection: { id: 'acme', name: 'Acme' } });
    expect(unknown.body).toEqual(known.body);
    expect(known.hint!.attrs).toMatchObject({ path: '/auth/providers/acme', httponly: true, samesite: 'Lax' });
    for (const email of ['known@example.com', 'nobody@example.com', 'a@mail.acme.com']) expect(await find(email)).toEqual({ status: 200, body: { connection: null }, hint: undefined });
    expect(await find('acme.com')).toMatchObject({ status: 400, body: { error: 'invalid_email' } });
    await made.call('settings/set', { methods: { password: ON } });
    expect((await find('known@acme.com')).body).toEqual({ connection: null });
  });
});

describe('signing in through a connection', () => {
  it('EC10: a new address in the domain gets an account; the request carries the address as login_hint, which no madAuth URL has', async () => {
    const made = await withAcme();
    const found = await post(made.app, '/auth/sso/find', { email: 'linus@acme.com' });
    const hint = `madauth_login_hint=${cookies(found).madauth_login_hint!.value}`;
    // Used once: the next one to open the start link in this browser isn't met with the address.
    const start = await made.app.request(`/auth/providers/acme/start?${RETURN}`, { headers: { Cookie: hint } });
    expect(cookies(start).madauth_login_hint).toMatchObject({ value: '', attrs: { 'max-age': '0', path: '/auth/providers/acme' } });
    const { authorize, location, claims } = await signIn(made, linus(), { cookie: hint });
    expect(authorize.searchParams.get('login_hint')).toBe('linus@acme.com');
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authorize.searchParams.get('nonce')).toBeTruthy();
    expect(location).toBe(`${APP_ORIGIN}/page`);
    expect(claims).toMatchObject({ email: 'linus@acme.com', name: 'Linus', amr: ['acme'] });
    expect(made.hook.calls.find((c) => c.type === 'user.signing_up' && c.data.email === 'linus@acme.com')!.data).toMatchObject({ method: 'acme' });
    expect(made.hook.calls.filter((c) => c.type === 'user.signed_up').at(-1)!.data).toMatchObject({ method: 'acme', user: { email: 'linus@acme.com' } });
    // The same account comes back to the same user.
    expect((await signIn(made, linus())).claims?.sub).toBe(claims!.sub);
  });

  it('EC11: an address in another domain never signs in, gets an account or joins one', async () => {
    const made = await withAcme();
    await signUpVerified(made.app, made.hook, 'victim@example.com');
    for (const email of ['ada@example.com', 'victim@example.com', 'new@example.com', 'a@mail.acme.com', 'a@acme.com.evil.com', 'a@notacme.com']) {
      const { location, session } = await signIn(made, linus({ email, email_verified: true, sub: `sub-${email}` }));
      expect(errorOf(location), email).toBe('sso_domain_mismatch');
      expect(session).toBeUndefined();
    }
    for (const email of ['ada@example.com', 'victim@example.com']) {
      const user = await made.users.findByEmail(email);
      expect((await made.users.accounts(user!.id)).map(methodOf)).toEqual(['password']);
    }
    expect(await made.users.findByEmail('new@example.com')).toBeNull();
    // Nor when the ID token has no address and userinfo tells the other one.
    const viaUserinfo = await signIn(made, { idToken: { sub: 'u-9' }, userinfo: { sub: 'u-9', email: 'ada@example.com', email_verified: true } });
    expect(errorOf(viaUserinfo.location)).toBe('sso_domain_mismatch');
  });

  it('EC12: a known account is held to the domains too: its address now, its user’s address, and the connection’s domains', async () => {
    const made = await withAcme();
    const first = await signIn(made, linus());
    expect(errorOf((await signIn(made, linus({ email: 'linus@example.com' }))).location)).toBe('sso_domain_mismatch');
    // The user moved their account to a private address: the company no longer signs in there.
    const moveTo = async (email: string) => made.users.changeEmail((await made.users.findById(first.claims!.sub!))!, email, email, true);
    expect(await moveTo('linus@example.com')).toBe(true);
    expect(errorOf((await signIn(made, linus())).location)).toBe('sso_domain_mismatch');
    expect(await moveTo('linus@acme.com')).toBe(true);
    expect((await signIn(made, linus())).claims?.sub).toBe(first.claims!.sub);
    await made.call('providers/update', { id: 'acme', domains: 'acme.de' });
    expect(errorOf((await signIn(made, linus())).location)).toBe('sso_domain_mismatch');
  });

  it('EC13: joins the existing user whose address is confirmed, who keeps their other methods', async () => {
    const made = await withAcme();
    await signUpVerified(made.app, made.hook, 'linus@acme.com', PASSWORD);
    const user = await made.users.findByEmail('linus@acme.com');
    const { claims } = await signIn(made, linus({ email: 'Linus@Acme.com' }));
    expect(claims?.sub).toBe(user!.id);
    expect((await made.users.accounts(user!.id)).map(methodOf).sort()).toEqual(['acme', 'password']);
    expect(made.hook.calls.filter((c) => c.type === 'user.method_added').map((c) => c.data)).toEqual([{ user: expect.objectContaining({ id: user!.id }), method: 'acme', email: 'Linus@Acme.com' }]);
    expect((await post(made.app, '/auth/password/signin', { email: 'linus@acme.com', password: PASSWORD })).status).toBe(200);
    // The company makes the account anew: the user has the new one, not both.
    expect((await signIn(made, linus({ sub: 'u-2' }))).claims?.sub).toBe(user!.id);
    expect((await made.users.accounts(user!.id)).map(methodOf).sort()).toEqual(['acme', 'password']);
    // The methods name the connection, which the public settings don't.
    const session = (await signIn(made, linus({ sub: 'u-2' }))).session!;
    const { methods } = (await (await made.app.request('/auth/methods', { headers: { Cookie: `madauth_session=${session}` } })).json()) as { methods: Record<string, unknown>[] };
    expect(methods.find((entry) => entry.method === 'acme')).toMatchObject({ connection: { name: 'Acme', secondFactor: 'none' } });
  });

  it('EC28: an address the company gave to someone else doesn’t open the account of who had it and still works there', async () => {
    const made = await withAcme();
    const { claims } = await signIn(made, linus());
    // Renamed at the company: the account knows, the user here keeps the old address.
    expect((await signIn(made, linus({ email: 'linus.new@acme.com' }))).claims?.sub).toBe(claims!.sub);
    const other = await signIn(made, linus({ sub: 'u-2' }));
    expect(errorOf(other.location)).toBe('email_taken');
    expect(other.session).toBeUndefined();
    expect((await signIn(made, linus({ email: 'linus.new@acme.com' }))).claims?.sub).toBe(claims!.sub);
  });

  it('EC29: finds the user of an international domain however it is spelled', async () => {
    expect(addressForms('A@MÜNCHEN.example')).toEqual(['a@münchen.example', 'a@xn--mnchen-3ya.example']);
    expect(addressForms('a@xn--mnchen-3ya.example')).toEqual(['a@xn--mnchen-3ya.example', 'a@münchen.example']);
    expect(addressForms('A@acme.com')).toEqual(['a@acme.com']);
    const made = await withAcme({ domains: 'münchen.example' });
    for (const [sub, stored, told] of [['p', 'p@xn--mnchen-3ya.example', 'p@münchen.example'], ['u', 'u@münchen.example', 'u@xn--mnchen-3ya.example']] as const) {
      await signUpVerified(made.app, made.hook, stored);
      const user = await made.users.findByEmail(stored);
      expect((await signIn(made, linus({ sub, email: told }))).claims?.sub, stored).toBe(user!.id);
      // Made anew at the company, spelled the other way: still the same address.
      expect((await signIn(made, linus({ sub: `${sub}-2`, email: stored }))).claims?.sub, stored).toBe(user!.id);
    }
  });

  it('EC14: refuses an existing user whose address is not confirmed, and changes nothing about them', async () => {
    const made = await withAcme();
    await post(made.app, '/auth/password/signup', { email: 'linus@acme.com', password: PASSWORD, name: 'Not Linus', redirectTo: REDIRECT_TO });
    const { location, session } = await signIn(made, linus({ email_verified: true }));
    expect(errorOf(location)).toBe('sso_account_unconfirmed');
    expect(session).toBeUndefined();
    const user = await made.users.findByEmail('linus@acme.com');
    expect(user!.emailVerified).toBe(false);
    expect((await made.users.accounts(user!.id)).map(methodOf)).toEqual(['password']);
  });

  it('EC15: with signUp off only existing users come in, and it can be changed', async () => {
    const made = await withAcme({ signUp: false });
    expect(errorOf((await signIn(made, linus())).location)).toBe('sso_sign_up_disabled');
    expect(await made.users.findByEmail('linus@acme.com')).toBeNull();
    await signUpVerified(made.app, made.hook, 'grace@acme.com');
    expect((await signIn(made, linus({ email: 'grace@acme.com', sub: 'g-1' }))).claims).toMatchObject({ email: 'grace@acme.com' });
    // Off, it is still a way in: the only method that is on can be set.
    expect((await made.call('settings/set', { methods: { acme: ON } })).error).toBeUndefined();
    expect((await made.call('settings/method', { method: 'acme', setting: ON })).error).toBeUndefined();
    await made.call('providers/update', { id: 'acme', signUp: true });
    expect((await signIn(made, linus())).claims).toMatchObject({ email: 'linus@acme.com' });
  });

  it('EC16: the sign-up check can refuse a new user', async () => {
    const made = await withAcme();
    made.hook.respond = (call) => (call.type === 'user.signing_up' ? { allow: false } : undefined);
    expect(errorOf((await signIn(made, linus())).location)).toBe('signup_rejected');
    made.hook.fail = 'network';
    expect(errorOf((await signIn(made, linus())).location)).toBe('temporarily_unavailable');
    expect(await made.users.findByEmail('linus@acme.com')).toBeNull();
  });

  it("EC17: takes an address without email_verified, never one the provider doesn't vouch for", async () => {
    const made = await withAcme();
    for (const denied of [{ email_verified: false }, { email_verified: 'false' }, { email_verified: null }, { xms_edov: false }, { xms_edov: '0' }]) {
      const { location } = await signIn(made, linus(denied));
      expect(errorOf(location), JSON.stringify(denied)).toBe('email_unverified');
    }
    expect(errorOf((await signIn(made, { idToken: { sub: 'u-1', email_verified: false }, userinfo: { sub: 'u-1', email: 'linus@acme.com' } })).location)).toBe('email_unverified');
    // No address at all: never one the user types.
    const none = await signIn(made, { idToken: { sub: 'u-1', preferred_username: 'linus@acme.com' }, userinfo: { sub: 'u-1' } });
    expect(errorOf(none.location)).toBe('email_unverified');
    expect((await post(made.app, '/auth/providers/acme/address', { email: 'linus@acme.com', redirectTo: REDIRECT_TO })).status).toBe(404);
    expect((await made.app.request('/auth/providers/acme/address')).status).toBe(404);
    expect(made.hook.calls.some((c) => c.data.to === 'linus@acme.com')).toBe(false);
    expect(await made.users.findByEmail('linus@acme.com')).toBeNull();
    for (const [i, fine] of [{}, { email_verified: true }, { email_verified: 'true' }, { xms_edov: true }].entries()) {
      expect((await signIn(made, linus({ ...fine, sub: `s-${i}` }))).claims, JSON.stringify(fine)).toMatchObject({ email: 'linus@acme.com' });
    }
  });

  it("EC18: at Google, only an account of the company's Workspace counts (hd)", async () => {
    const made = await withAcme({}, { issuer: 'https://accounts.google.com' });
    expect(errorOf((await signIn(made, linus({ email_verified: true }))).location)).toBe('email_unverified');
    expect(errorOf((await signIn(made, linus({ email_verified: true, hd: 'evil.com' }))).location)).toBe('email_unverified');
    expect((await signIn(made, linus({ email_verified: true, hd: 'acme.com' }))).claims).toMatchObject({ email: 'linus@acme.com' });
  });

  it('EC19: the ID token must be for this client and this sign-in, and the state must hold', async () => {
    const made = await withAcme();
    expect(errorOf((await signIn(made, { ...linus(), audience: 'another-client' })).location)).toBe('verification_failed');
    expect(errorOf((await signIn(made, linus({ nonce: 'another' }))).location)).toBe('verification_failed');
    expect(errorOf((await signIn(made, linus(), { change: (q) => q.replace(/state=[^&]+/, 'state=x') })).location)).toBe('verification_failed');
  });

  it('EC20: the callback must come from the connection’s issuer (iss, RFC 9207)', async () => {
    const made = await withAcme({}, { namesItself: true });
    expect((await signIn(made, linus())).session).toBeDefined();
    expect(errorOf((await signIn(made, linus(), { change: (q) => q.replace(/&iss=.*/, '') })).location)).toBe('verification_failed');
    expect(errorOf((await signIn(made, linus(), { change: (q) => q.replace(/&iss=.*/, '&iss=https%3A%2F%2Fevil.com') })).location)).toBe('verification_failed');
    // One that doesn't announce it may leave it out, but not send another's.
    const silent = await withAcme();
    expect(errorOf((await signIn(silent, linus(), { change: (q) => `${q}&iss=https%3A%2F%2Fevil.com` })).location)).toBe('verification_failed');
  });

  it("EC21: asks for madAuth's second factor by its own policy, whatever the provider's amr says", async () => {
    const made = await withAcme({}, {}, 'required');
    const { location, session } = await signIn(made, linus({ amr: ['mfa'] }));
    expect(session).toBeFalsy();
    expect(location).toContain('madauth_next=second-factor-setup');
  });

  it('EC22: is never linked by hand, which would skip the domain', async () => {
    const made = await withAcme();
    const start = await made.app.request(`/auth/providers/acme/start?${RETURN}&link=1`, { headers: { Cookie: made.cookie } });
    expect(errorOf(start.headers.get('location')!)).toBe('method_disabled');
  });

  it('EC23: a name of two parts, when there is no whole one', async () => {
    const made = await withAcme();
    expect((await signIn(made, linus({ name: undefined, given_name: 'Linus', family_name: 'Torvalds' }))).claims).toMatchObject({ name: 'Linus Torvalds' });
  });

  it('EC24: removed, it signs nobody in; its users stay, and are counted; added again, it brings them back', async () => {
    const made = await withAcme();
    const { claims } = await signIn(made, linus());
    expect(await made.call('providers/remove', { id: 'acme', dryRun: true })).toMatchObject({ usersWithoutSignIn: 1 });
    await made.call('providers/remove', { id: 'acme' });
    expect((await made.app.request(`/auth/providers/acme/start?${RETURN}`)).status).toBe(404);
    expect(await made.users.findByEmail('linus@acme.com')).not.toBeNull();
    // As a plain provider under the same id, it is asked for an address it vouches for again.
    await made.call('providers/add', { ...CONNECTION, issuer: made.idp.issuer });
    await made.call('settings/set', { methods: { password: ON, acme: ON } });
    expect((await signIn(made, linus())).claims?.sub).toBe(claims!.sub);
  });
});

describe('the start link', () => {
  const start = (made: Made, query = '') => made.app.request(`/auth/providers/acme/start${query}`);

  it('EC25: starts the normal flow from anywhere, and ends at the app', async () => {
    const made = await withAcme();
    const { authorize, location, session } = await signIn(made, linus(), { query: `iss=${encodeURIComponent(made.idp.issuer)}&login_hint=linus%40acme.com` });
    expect(authorize.searchParams.get('login_hint')).toBe('linus@acme.com');
    expect(session).toBeDefined();
    expect(location).toBe(`${APP_ORIGIN}/`);
    const target = `target_link_uri=${encodeURIComponent(`${APP_ORIGIN}/reports`)}`;
    expect((await signIn(made, linus(), { query: target })).location).toBe(`${APP_ORIGIN}/reports`);
  });

  it('EC26: goes to none but the apps, and takes no other issuer', async () => {
    const made = await withAcme();
    expect((await signIn(made, linus(), { query: 'target_link_uri=https%3A%2F%2Fevil.com%2F' })).location).toBe(`${APP_ORIGIN}/`);
    expect((await start(made, '?iss=https%3A%2F%2Fevil.com')).status).toBe(400);
    expect((await start(made, '?return_to=https%3A%2F%2Fevil.com')).status).toBe(400);
    await made.call('settings/set', { methods: { password: ON } });
    expect((await start(made)).headers.get('location')).toBe(`${APP_ORIGIN}/#madauth_error=method_disabled&madauth_method=acme`);
  });

  it('EC27: is for connections only: another provider still needs return_to', async () => {
    const idp = await fakeOidcProvider();
    const made = await withAdmin(idp);
    await made.call('providers/add', { ...CONNECTION, domains: undefined, issuer: idp.issuer });
    await made.call('settings/set', { methods: { password: ON, acme: ON } });
    expect((await start(made)).status).toBe(400);
  });
});

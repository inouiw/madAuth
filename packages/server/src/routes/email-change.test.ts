// Changing the address. Behaviour described in "Changing the address" in docs/sign-in-methods.md; update the doc
// when changing it.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ALL_EVENTS, REDIRECT_TO, WEBHOOK_SECRET, WEBHOOK_URL, cookies, linkAndCode, passwordApp, post, setClaims, signUpVerified } from '../test/helpers.js';

type Made = ReturnType<typeof passwordApp>;
type App = Made['app'];

const START = 1_700_000_015_000;
const grace = { email: 'grace@example.com', password: 'correct horse battery' };
const NEW = 'Grace.Hopper@Example.org';

afterEach(() => {
  vi.useRealTimers();
});

const startClock = () => vi.useFakeTimers({ toFake: ['Date'], now: START });
const advance = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });

/** Grace, signed up with a password just now: the cookies of her session (and its renewal) at this browser. */
async function withGrace(made: Made = passwordApp()) {
  startClock();
  await post(made.app, '/auth/password/signup', { ...grace, name: 'Grace Hopper', redirectTo: REDIRECT_TO });
  const res = await post(made.app, '/auth/email/verify', { token: linkAndCode(made.hook.lastEmail()).token });
  const set = cookies(res);
  made.hook.calls.length = 0;
  // A minute later, so the change's e-mail isn't held back by the confirmation's.
  advance(61_000);
  return { ...made, cookie: `madauth_session=${set.madauth_session.value}; madauth_renewal=${set.madauth_renewal.value}` };
}

const change = (app: App, cookie: string, email = NEW) => post(app, '/auth/email/change', { email, redirectTo: REDIRECT_TO }, { Cookie: cookie });
const confirm = (app: App, data: Record<string, unknown>, cookie?: string) =>
  post(app, '/auth/email/change/confirm', { redirectTo: REDIRECT_TO, ...data }, cookie ? { Cookie: cookie } : {});
const signIn = (app: App, email: string) => post(app, '/auth/password/signin', { email, password: grace.password });
/** A new sign-in with the password: the cookies of its session, which counts as recent for two minutes. */
async function freshCookie(app: App, email: string) {
  const set = cookies(await signIn(app, email));
  return `madauth_session=${set.madauth_session.value}; madauth_renewal=${set.madauth_renewal.value}`;
}
const eventsOf = (hook: Made['hook'], type: string) => hook.calls.filter((call) => call.type === type);
const sessionOf = async (app: App, cookie: string) => (await (await app.request('/auth/session', { headers: { Cookie: cookie } })).json()) as { user?: { email: string } };

describe('changing the address', () => {
  it('E1: the link goes to the new address; using it makes the change, tells the former address and keeps the session going', async () => {
    const { app, hook, store, cookie } = await withGrace();

    expect((await change(app, cookie)).status).toBe(202);
    const mail = hook.lastEmail()!;
    expect(mail).toMatchObject({ type: 'email.send_email_change', data: { to: NEW, site: 'app.example.com', user: { name: 'Grace Hopper' } } });
    expect(linkAndCode(mail).link.startsWith(`${REDIRECT_TO}#madauth_change=`)).toBe(true);
    // Nothing changes before the new inbox answers.
    expect((await signIn(app, grace.email)).status).toBe(200);
    expect((await store.findMany('verification', { purpose: 'change' }))[0].email).toBe(NEW);

    const res = await confirm(app, { token: linkAndCode(mail).token });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ email: NEW });
    const [user] = await store.findMany('user', { emailNormalized: 'grace.hopper@example.org' });
    expect(user).toMatchObject({ email: NEW, emailVerified: true });
    expect(hook.lastEmail()).toMatchObject({ type: 'email.send_email_changed', data: { to: grace.email, link: REDIRECT_TO, site: 'app.example.com' } });
    expect(JSON.stringify(hook.lastEmail())).not.toContain('example.org');
    expect(eventsOf(hook, 'user.email_changed')).toEqual([
      expect.objectContaining({ data: { user: { id: user.id, email: NEW, name: 'Grace Hopper' }, previousEmail: grace.email, via: 'link' } }),
    ]);
    // The password signs in with the new address, not the old one, which is free now.
    expect((await signIn(app, NEW)).status).toBe(200);
    expect((await signIn(app, grace.email)).status).toBe(401);
    // The session goes on, and shows the new address.
    expect((await sessionOf(app, cookie)).user?.email).toBe(NEW);
  });

  it('E2: needs a sign-in within the last two minutes', async () => {
    const { app, hook, cookie } = await withGrace();
    expect((await post(app, '/auth/email/change', { email: NEW, redirectTo: REDIRECT_TO })).status).toBe(401);
    advance(2 * 60_000 + 1);

    const res = await change(app, cookie);

    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ error: 'reauth_required' });
    expect(hook.emails()).toEqual([]);
  });

  it('E3: the code works only for the user, signed in at this browser', async () => {
    const { app, hook, store, cookie } = await withGrace();
    await change(app, cookie);
    const { code } = linkAndCode(hook.lastEmail());

    expect(await (await confirm(app, { code })).json()).toMatchObject({ error: 'no_session' });
    expect(await (await confirm(app, { code: code === '000000' ? '111111' : '000000' }, cookie)).json()).toMatchObject({ error: 'code_invalid' });
    const res = await confirm(app, { code }, cookie);

    expect(await res.json()).toEqual({ email: NEW });
    // The cookies of this browser carry the new address at once.
    expect(cookies(res).madauth_session).toBeDefined();
    expect((await store.findMany('user', { email: NEW })).length).toBe(1);
    expect(eventsOf(hook, 'user.email_changed')[0].data).toMatchObject({ via: 'code' });
  });

  it('E4: an address another account has gets the same answer, and its owner is told instead', async () => {
    const made = passwordApp();
    startClock();
    await signUpVerified(made.app, made.hook, 'ada@example.com', 'another good password');
    const { app, hook, store, cookie } = await withGrace(made);

    const res = await change(app, cookie, 'ADA@example.com');

    expect(res.status).toBe(202);
    expect(hook.emails()).toEqual([expect.objectContaining({ type: 'email.send_already_registered', data: expect.objectContaining({ to: 'ada@example.com', methods: ['password'] }) })]);
    expect(await store.findMany('verification', { purpose: 'change' })).toEqual([]);
  });

  it('E5: proving the new inbox wins over a sign-up nobody finished, but not over an account that took the address meanwhile', async () => {
    const { app, hook, store, cookie } = await withGrace();
    await change(app, cookie);
    const first = linkAndCode(hook.lastEmail()).token;
    // Someone starts a sign-up with the new address and never confirms it.
    await post(app, '/auth/password/signup', { email: NEW, password: 'a password of theirs', redirectTo: REDIRECT_TO });

    expect((await confirm(app, { token: first })).status).toBe(200);
    expect(await store.findMany('user', {})).toHaveLength(1);

    // Back to the first address; meanwhile Ada signs up with it and confirms it.
    advance(61_000);
    await change(app, await freshCookie(app, NEW), grace.email);
    const back = linkAndCode(hook.lastEmail()).token;
    advance(61_000);
    await signUpVerified(app, hook, grace.email, 'adas own password');

    const res = await confirm(app, { token: back });

    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ error: 'email_taken' });
    expect((await store.findMany('user', { emailNormalized: 'grace.hopper@example.org' })).length).toBe(1);
  });

  it('E6: links sent to the former address stop working', async () => {
    const { app, hook } = await withGrace();
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const reset = linkAndCode(hook.lastEmail()).token;
    advance(61_000);
    await change(app, await freshCookie(app, grace.email));
    await confirm(app, { token: linkAndCode(hook.lastEmail()).token });

    const res = await post(app, '/auth/password/reset', { token: reset, password: 'a new password of mine' });

    expect(await res.json()).toMatchObject({ error: 'link_invalid' });
  });

  it('E7: the user\'s other sessions show the new address at their next check', async () => {
    const made = await withGrace();
    const { app, hook, cookie } = made;
    const other = cookies(await signIn(app, grace.email));
    const otherCookie = `madauth_session=${other.madauth_session.value}; madauth_renewal=${other.madauth_renewal.value}`;
    await change(app, cookie);
    await confirm(app, { token: linkAndCode(hook.lastEmail()).token });

    expect((await sessionOf(app, otherCookie)).user?.email).toBe(NEW);
  });

  it('E8: refuses the address the user has, an invalid one, and a second request within a minute, whoever has the address', async () => {
    const made = passwordApp();
    startClock();
    await signUpVerified(made.app, made.hook, 'ada@example.com', 'another good password');
    const { app, cookie } = await withGrace(made);
    expect(await (await change(app, cookie, 'GRACE@example.com')).json()).toMatchObject({ error: 'same_email' });
    expect(await (await change(app, cookie, 'not an address')).json()).toMatchObject({ error: 'invalid_email' });

    expect((await change(app, cookie, 'ada@example.com')).status).toBe(202);
    expect(await (await change(app, cookie)).json()).toMatchObject({ error: 'too_soon' });
    advance(61_000);
    const again = await freshCookie(app, grace.email);
    expect((await change(app, again)).status).toBe(202);
    expect(await (await change(app, again, 'ada@example.com')).json()).toMatchObject({ error: 'too_soon' });
  });

  it('E9: is off unless the webhook takes email.send_email_change', async () => {
    const events = new Set([...ALL_EVENTS].filter((type) => type !== 'email.send_email_change'));
    const { app, cookie } = await withGrace(passwordApp({ webhook: { url: WEBHOOK_URL, secret: WEBHOOK_SECRET, events } }));

    expect(await (await app.request('/auth/config')).json()).toMatchObject({ email: { verification: true, change: false } });
    expect((await change(app, cookie)).status).toBe(404);
  });
});

describe('an admin resetting a sign-in with a new address', () => {
  it('E10: the user gets the new address, unconfirmed, and signs up again with it; the former address is not told', async () => {
    const made = passwordApp();
    startClock();
    const admin = `madauth_session=${await signUpVerified(made.app, made.hook, 'admin@example.com', 'the admins own password')}`;
    await setClaims(made.store, 'admin@example.com', { roles: ['admin'] });
    advance(61_000);
    const { app, hook, store } = await withGrace(made);
    const [before] = await store.findMany('user', { emailNormalized: grace.email });
    advance(1000);

    const res = await post(app, '/auth/admin/sign-in/reset', { email: grace.email, newEmail: NEW }, { Cookie: admin });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ email: 'grace.hopper@example.org', userId: before.id });
    expect((await store.findOne('user', { id: before.id as string }))).toMatchObject({ email: NEW, emailVerified: false });
    expect(hook.emails()).toEqual([]);
    expect(eventsOf(hook, 'user.email_changed')[0].data).toMatchObject({ previousEmail: grace.email, by: 'admin@example.com' });
    // She signs up again with the new address and keeps her id.
    advance(61_000);
    await post(app, '/auth/password/signup', { email: NEW, password: grace.password, redirectTo: REDIRECT_TO });
    await post(app, '/auth/email/verify', { token: linkAndCode(hook.lastEmail()).token });
    expect((await store.findOne('user', { emailNormalized: 'grace.hopper@example.org' }))?.id).toBe(before.id);
  });

  it('E11: refuses an address another account has', async () => {
    const made = passwordApp();
    startClock();
    const admin = `madauth_session=${await signUpVerified(made.app, made.hook, 'admin@example.com', 'the admins own password')}`;
    await setClaims(made.store, 'admin@example.com', { roles: ['admin'] });
    const { app, store } = await withGrace(made);

    const res = await post(app, '/auth/admin/sign-in/reset', { email: grace.email, newEmail: 'admin@example.com' }, { Cookie: admin });

    expect(res.status).toBe(409);
    expect((await store.findOne('user', { emailNormalized: grace.email }))?.emailVerified).toBe(true);
  });
});

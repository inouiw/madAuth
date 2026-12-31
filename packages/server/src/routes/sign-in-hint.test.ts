// The sign-in hint. Behaviour described in "The sign-in hint" in docs/sign-in-methods.md; update the doc when
// changing it.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ALL_EVENTS, REDIRECT_TO, WEBHOOK_SECRET, WEBHOOK_URL, passwordApp, post, signUpVerified } from '../test/helpers.js';

type App = ReturnType<typeof passwordApp>['app'];

const START = 1_700_000_015_000;
const GRACE = 'grace@example.com';
const STRANGER = 'Nobody@Example.org';

afterEach(() => {
  vi.useRealTimers();
});

const startClock = () => vi.useFakeTimers({ toFake: ['Date'], now: START });
const advance = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
const hint = (app: App, email: string, more: Record<string, unknown> = {}) => post(app, '/auth/email/sign-in-hint', { email, redirectTo: REDIRECT_TO, ...more });
const without = (...types: string[]) => ({ webhook: { url: WEBHOOK_URL, secret: WEBHOOK_SECRET, events: new Set([...ALL_EVENTS].filter((type) => !types.includes(type))) } });
const config = async (app: App) => (await (await app.request('/auth/config')).json()) as { email: { signInHint?: string } };

describe('the sign-in hint', () => {
  it('H1: the owner of an address that signs in is told how, and the page gets the same answer as for any address', async () => {
    startClock();
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);

    const res = await hint(app, 'Grace@Example.com', { locale: 'de' });

    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({});
    expect(hook.lastEmail()).toMatchObject({
      type: 'email.send_sign_in_hint',
      data: { to: GRACE, methods: ['password'], site: 'app.example.com', link: REDIRECT_TO, locale: 'de', user: { name: 'Grace Hopper' } },
    });
    expect((await config(app)).email.signInHint).toBe('all');
  });

  it('H2: an address madAuth does not know is told that it has no account, once a minute, and only its hash is kept', async () => {
    startClock();
    const { app, hook, store } = passwordApp();

    const res = await hint(app, STRANGER, { locale: 'de' });

    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({});
    expect(hook.emails()).toEqual([{ type: 'email.send_no_account', data: expect.objectContaining({ to: STRANGER, site: 'app.example.com', link: REDIRECT_TO, locale: 'de' }) }]);
    expect(hook.lastEmail()!.data.user).toBeUndefined();
    // No user is made, and the record that limits the e-mails names no address.
    expect(await store.findMany('user', {})).toEqual([]);
    expect(JSON.stringify(await store.findMany('verification', {}))).not.toContain('nobody');

    // Within the minute: the same answer, no second e-mail, however the address is written.
    advance(30_000);
    expect((await hint(app, 'nobody@example.org')).status).toBe(202);
    expect(hook.emails()).toHaveLength(1);
    // Another address is counted by itself.
    expect((await hint(app, 'other@example.org')).status).toBe(202);
    expect(hook.emails()).toHaveLength(2);

    advance(31_000);
    expect((await hint(app, STRANGER)).status).toBe(202);
    expect(hook.emails()).toHaveLength(3);
  });

  it('H3: the notes of addresses told earlier go as others are noted', async () => {
    startClock();
    const { app, store } = passwordApp();
    await hint(app, 'one@example.org');
    await hint(app, 'two@example.org');
    expect(await store.findMany('verification', { purpose: 'hint' })).toHaveLength(2);

    advance(61_000);
    await hint(app, 'three@example.org');

    expect(await store.findMany('verification', { purpose: 'hint' })).toHaveLength(1);
  });

  it('H4: a sign-up nobody finished counts as no account, and the e-mail is counted with the sign-up\'s own', async () => {
    startClock();
    const { app, hook } = passwordApp();
    await post(app, '/auth/password/signup', { email: GRACE, password: 'correct horse battery', redirectTo: REDIRECT_TO });
    hook.calls.length = 0;

    // The confirmation went out just now: nothing more for a minute.
    expect((await hint(app, GRACE)).status).toBe(202);
    expect(hook.emails()).toEqual([]);

    advance(61_000);
    expect((await hint(app, GRACE)).status).toBe(202);
    // Not the password someone (perhaps someone else) typed: nobody signs in with it yet.
    expect(hook.lastEmail()).toMatchObject({ type: 'email.send_no_account', data: { to: GRACE } });
    expect(hook.lastEmail()!.data.methods).toBeUndefined();
    // Nor the user of that sign-up: the call is the same as for an address madAuth doesn't know.
    expect(hook.lastEmail()!.data.user).toBeUndefined();

    // Counted with the sign-up's e-mails: none for the next minute.
    expect((await hint(app, GRACE)).status).toBe(202);
    expect(hook.emails()).toHaveLength(1);
  });

  it('H5: a user who signs in gets one e-mail a minute, whatever it is for', async () => {
    startClock();
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    hook.calls.length = 0;

    expect((await hint(app, GRACE)).status).toBe(202);
    expect(hook.emails()).toEqual([]);
  });

  it('H6: a receiver that does not tell strangers: only addresses with an account get an e-mail, and the config says so', async () => {
    startClock();
    const { app, hook, store } = passwordApp(without('email.send_no_account'));
    await signUpVerified(app, hook);
    advance(61_000);
    hook.calls.length = 0;

    expect((await hint(app, STRANGER)).status).toBe(202);
    expect(hook.emails()).toEqual([]);
    expect(await store.findMany('verification', { purpose: 'hint' })).toEqual([]);
    expect((await hint(app, GRACE)).status).toBe(202);
    expect(hook.lastEmail()).toMatchObject({ type: 'email.send_sign_in_hint' });
    expect((await config(app)).email.signInHint).toBe('accounts');
  });

  it('H7: without email.send_sign_in_hint the route is not there, and the config leaves the hint out', async () => {
    const { app } = passwordApp(without('email.send_sign_in_hint'));

    expect((await hint(app, GRACE)).status).toBe(404);
    expect((await config(app)).email.signInHint).toBeUndefined();
  });

  it('H8: an e-mail the receiver did not take is said, and can be asked for again at once', async () => {
    startClock();
    const { app, hook } = passwordApp();
    hook.fail = 500;

    expect((await hint(app, STRANGER)).status).toBe(503);

    hook.fail = undefined;
    expect((await hint(app, STRANGER)).status).toBe(202);
    expect(hook.lastEmail()).toMatchObject({ type: 'email.send_no_account', data: { to: STRANGER } });
  });

  it('H9: the address must be one, and the link must go to an allowed page', async () => {
    const { app, hook } = passwordApp();

    expect((await hint(app, 'not-an-address')).status).toBe(400);
    expect((await post(app, '/auth/email/sign-in-hint', { email: GRACE, redirectTo: 'https://evil.example/' })).status).toBeGreaterThanOrEqual(400);
    expect(hook.emails()).toEqual([]);
  });

  it('H10: a wrong password and an unknown address get the same answer, which says so', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);

    const wrong = await post(app, '/auth/password/signin', { email: GRACE, password: 'wrong password here' });
    const unknown = await post(app, '/auth/password/signin', { email: STRANGER, password: 'wrong password here' });

    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    const answer = { error: 'invalid_credentials', message: 'E-mail or password is wrong, or there is no account for this address.' };
    expect(await wrong.json()).toEqual(answer);
    expect(await unknown.json()).toEqual(answer);
  });
});

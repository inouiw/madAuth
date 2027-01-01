// Behaviour described in docs/password-security.md; update the doc when changing it.
import { createLocalJWKSet, jwtVerify } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as passwordModule from '../password.js';
import { hashLinkToken, hashPassword } from '../password.js';
import {
  APP_ORIGIN,
  ISSUER,
  REDIRECT_TO,
  cookies,
  getNonce,
  googleIdToken,
  linkAndCode,
  passwordApp,
  post,
  signUpVerified,
  testApp,
  verify,
} from '../test/helpers.js';
import { Users, passwordAccountKey } from '../users.js';
import { RESET_TTL_MS, VERIFY_TTL_MS } from './password.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const grace = { email: 'grace@example.com', password: 'correct horse battery' };
const signUp = (app: ReturnType<typeof passwordApp>['app'], body: Record<string, unknown> = {}) =>
  post(app, '/auth/password/signup', { ...grace, name: 'Grace Hopper', redirectTo: REDIRECT_TO, ...body });
const signIn = (app: ReturnType<typeof passwordApp>['app'], body: Record<string, unknown> = {}) =>
  post(app, '/auth/password/signin', { ...grace, ...body });

/** Moves the clock forward without touching timers, so scrypt's callbacks still run. */
function advance(ms: number) {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
}

describe('sign-up and e-mail verification', () => {
  it('A1: sends a link to redirectTo and a code, and stores only their hashes', async () => {
    const { app, hook, store } = passwordApp();

    const res = await signUp(app);

    expect(res.status).toBe(202);
    expect(hook.emails()).toHaveLength(1);
    const mail = hook.emails()[0];
    expect(mail).toMatchObject({
      type: 'email.send_verification',
      data: { to: 'grace@example.com', site: 'app.example.com', user: { name: 'Grace Hopper' }, expiresAt: expect.any(Number) },
    });
    const { link, token, code } = linkAndCode(mail);
    expect(link.startsWith(`${REDIRECT_TO}#madauth_verify=`)).toBe(true);
    expect(code).toMatch(/^\d{6}$/);

    const records = await store.findMany('verification', {});
    expect(records).toHaveLength(1);
    expect(records[0].id).toBe(hashLinkToken(token));
    expect(JSON.stringify(records)).not.toContain(token);
    expect(JSON.stringify(records)).not.toContain(code);
  });

  it('A2: answers the same for an existing account and mails its owner instead', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);

    const res = await signUp(app, { password: 'another password' });

    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({});
    expect(hook.lastEmail()).toMatchObject({ type: 'email.send_already_registered', data: { to: 'grace@example.com', link: REDIRECT_TO, methods: ['password'] } });
    // The existing password still works; the new one doesn't.
    expect((await signIn(app)).status).toBe(200);
    expect((await signIn(app, { password: 'another password' })).status).toBe(401);
  });

  it('rejects an invalid e-mail address or a short password', async () => {
    const { app, hook } = passwordApp();

    expect(await (await signUp(app, { email: 'nope' })).json()).toMatchObject({ error: 'invalid_email' });
    expect(await (await signUp(app, { password: 'short' })).json()).toMatchObject({ error: 'weak_password' });
    expect(hook.emails()).toHaveLength(0);
  });

  it('A3: an unverified account can not sign in', async () => {
    const { app } = passwordApp();
    await signUp(app);

    const res = await signIn(app);

    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ error: 'email_unverified' });
    expect(cookies(res).madauth_session).toBeUndefined();
  });

  it('A4: the link signs in once, with a madAuth session for the password method', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    const { token } = linkAndCode(hook.lastEmail());

    const res = await post(app, '/auth/email/verify', { token });

    expect(res.status).toBe(200);
    const { user } = (await res.json()) as { user: { id: string } };
    expect(user).toEqual({ id: expect.stringMatching(/^usr_/), email: 'grace@example.com', name: 'Grace Hopper', amr: ['pwd'], sessionId: expect.stringMatching(/^ses_/) });
    const jwks = createLocalJWKSet(await (await app.request('/.well-known/jwks.json')).json());
    const { payload } = await jwtVerify(cookies(res).madauth_session.value, jwks, { issuer: ISSUER });
    expect(payload).toMatchObject({ sub: user.id, amr: ['pwd'], sv: 0 });

    expect(await (await post(app, '/auth/email/verify', { token })).json()).toMatchObject({ error: 'link_invalid' });
    expect((await signIn(app)).status).toBe(200);
  });

  it('A4: the code signs in as well, once', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    const { code } = linkAndCode(hook.lastEmail());

    const res = await post(app, '/auth/email/verify', { email: 'Grace@Example.com', code: `${code.slice(0, 3)} ${code.slice(3)}` });

    expect(res.status).toBe(200);
    expect(cookies(res).madauth_session).toBeDefined();
    expect(await (await post(app, '/auth/email/verify', { email: grace.email, code })).json()).toMatchObject({
      error: 'code_invalid',
    });
  });

  it('sends the verification e-mail again on request, but not for verified accounts', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    advance(61_000);

    await post(app, '/auth/email/send-verification', { email: grace.email, redirectTo: REDIRECT_TO });

    expect(hook.emails()).toHaveLength(2);
    expect(linkAndCode(hook.emails()[1]).token).not.toBe(linkAndCode(hook.emails()[0]).token);
    await post(app, '/auth/email/verify', { token: linkAndCode(hook.lastEmail()).token });
    advance(122_000);
    const res = await post(app, '/auth/email/send-verification', { email: grace.email, redirectTo: REDIRECT_TO });
    expect(res.status).toBe(202);
    expect(hook.emails()).toHaveLength(2);
  });

  it('an unconfirmed sign-up can be repeated; the latest password and e-mail count', async () => {
    const { app, hook } = passwordApp();
    await signUp(app, { password: 'first password' });
    const first = linkAndCode(hook.lastEmail());
    advance(61_000);

    await signUp(app, { password: 'second password' });

    expect(hook.emails()).toHaveLength(2);
    expect((await post(app, '/auth/email/verify', { token: first.token })).status).toBe(400);
    await post(app, '/auth/email/verify', { token: linkAndCode(hook.lastEmail()).token });
    expect((await signIn(app, { password: 'second password' })).status).toBe(200);
    expect((await signIn(app, { password: 'first password' })).status).toBe(401);
  });
});

describe('a confirmed user without a sign-in method', () => {
  // Left by an interrupted Google sign-up: the user, but not the Google account, was written.
  async function interruptedGoogleSignUp() {
    const made = passwordApp();
    const { nonce, cookie } = await getNonce(made.app);
    await verify(made.app, await googleIdToken({ nonce, email: grace.email }), cookie);
    const [{ id: userId }] = await made.store.findMany('user', {});
    await made.store.delete('account', { userId });
    return { ...made, userId };
  }

  it('a password sign-up for it signs in only once its confirmation e-mail is used', async () => {
    const { app, hook } = await interruptedGoogleSignUp();
    advance(61_000);

    expect((await signUp(app)).status).toBe(202);

    const early = await signIn(app);
    expect(early.status).toBe(403);
    expect(await early.json()).toMatchObject({ error: 'email_unverified' });
    expect((await post(app, '/auth/email/verify', { token: linkAndCode(hook.lastEmail()).token })).status).toBe(200);
    expect((await signIn(app)).status).toBe(200);
  });

  it('a Google sign-in before the e-mail is used drops the password nobody confirmed', async () => {
    const { app, store, userId } = await interruptedGoogleSignUp();
    advance(61_000);
    await signUp(app);

    const { nonce, cookie } = await getNonce(app);
    expect((await verify(app, await googleIdToken({ nonce, email: grace.email }), cookie)).status).toBe(200);

    expect(await store.findMany('account', { userId })).toEqual([expect.objectContaining({ key: 'google:1001' })]);
    expect((await signIn(app)).status).toBe(401);
  });

  it('of two password sign-ups at once, the one that loses doesn\'t confirm the other\'s password', async () => {
    const { app } = await interruptedGoogleSignUp();
    advance(61_000);
    // The other sign-up links its password between this one's lookup and its own link.
    const link = Users.prototype.linkAccount;
    vi.spyOn(Users.prototype, 'linkAccount').mockImplementationOnce(async function (this: Users, userId) {
      await link.call(this, userId, { key: passwordAccountKey(userId), secret: await hashPassword('their password') });
      return null;
    });

    expect((await signUp(app)).status).toBe(202);

    expect((await signIn(app, { password: 'their password' })).status).toBe(403);
  });

  it('a sign-up that loses to an app setup confirmed meanwhile gives the address its confirmation back', async () => {
    const { app, store, userId } = await interruptedGoogleSignUp();
    advance(61_000);
    const link = Users.prototype.linkAccount;
    vi.spyOn(Users.prototype, 'linkAccount').mockImplementationOnce(async function (this: Users, id) {
      await link.call(this, id, { key: `totp:${id}`, primary: true, secret: 'x' });
      return null;
    });

    expect((await signUp(app)).status).toBe(202);

    expect(await store.findMany('user', { id: userId })).toEqual([expect.objectContaining({ emailVerified: true })]);
    expect(await store.findMany('account', { userId })).toEqual([expect.objectContaining({ key: `totp:${userId}` })]);
  });
});

describe('sign-in', () => {
  it('A5: answers the same for a wrong password and an unknown e-mail, and hashes in both cases', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    const dummy = vi.spyOn(passwordModule, 'verifyAgainstDummy');

    const wrongPassword = await signIn(app, { password: 'wrong password' });
    const unknownEmail = await signIn(app, { email: 'nobody@example.com' });

    expect(wrongPassword.status).toBe(401);
    expect(unknownEmail.status).toBe(401);
    expect(await wrongPassword.json()).toEqual(await unknownEmail.json());
    expect(dummy).toHaveBeenCalledOnce();
  });

  it('A6: makes further attempts wait after 5 failures, then resets the count on success', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);

    for (let i = 0; i < 5; i++) expect((await signIn(app, { password: 'wrong password' })).status).toBe(401);
    const locked = await signIn(app);

    expect(locked.status).toBe(429);
    expect(await locked.json()).toMatchObject({ error: 'too_many_attempts' });
    advance(1_100);
    expect((await signIn(app)).status).toBe(200);
    // The count was reset: another wrong password is a plain 401 again, and the right one works.
    expect((await signIn(app, { password: 'wrong password' })).status).toBe(401);
    expect((await signIn(app)).status).toBe(200);
  });

  it('A6: wrong passwords sent at the same time can not get around the wait', async () => {
    const { app, hook, store } = passwordApp();
    await signUpVerified(app, hook);
    await store.update('account', {}, { failedAttempts: 10 });

    const answers = await Promise.all(Array.from({ length: 5 }, () => signIn(app, { password: 'wrong password' })));

    expect(answers.map((res) => res.status).sort()).toEqual([401, 429, 429, 429, 429]);
    const [account] = await store.findMany('account', {});
    expect(account.failedAttempts).toBe(11);
    expect(account.lockedUntil as number).toBeGreaterThan(Date.now());
  });

  it('A6: the wait doubles with every further failure, up to 15 minutes', async () => {
    const { app, hook, store } = passwordApp();
    await signUpVerified(app, hook);
    await store.update('account', {}, { failedAttempts: 30 });

    const before = Date.now();
    await signIn(app, { password: 'wrong password' });

    const [account] = await store.findMany('account', {});
    expect(account.lockedUntil as number).toBeLessThanOrEqual(Date.now() + 15 * 60 * 1000);
    expect(account.lockedUntil as number).toBeGreaterThanOrEqual(before + 15 * 60 * 1000);
  });

  it('P2: replaces a hash with older parameters after a successful sign-in', async () => {
    const { app, hook, store } = passwordApp();
    await signUpVerified(app, hook);
    await store.update('account', {}, { secret: await hashPassword(grace.password, { logN: 14, r: 8, p: 1 }) });

    expect((await signIn(app)).status).toBe(200);

    const [account] = await store.findMany('account', {});
    expect(account.secret).toMatch(/^scrypt\$15\$8\$3\$/);
    expect((await signIn(app)).status).toBe(200);
  });

  it('A15: rejects requests from origins that are not allowed', async () => {
    const { app } = passwordApp();

    const res = await signIn(app);
    const evil = await post(app, '/auth/password/signin', grace, { Origin: 'https://evil.example' });

    expect(res.status).toBe(401);
    expect(evil.status).toBe(403);
  });
});

describe('password reset', () => {
  it('A7: resets with the link, signs in and ends older sessions', async () => {
    const { app, hook } = passwordApp();
    const oldSession = await signUpVerified(app, hook);
    advance(61_000);

    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { link, token } = linkAndCode(hook.lastEmail());
    expect(link.startsWith(`${REDIRECT_TO}#madauth_reset=`)).toBe(true);
    const res = await post(app, '/auth/password/reset', { token, password: 'new teapot sky!' });

    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ user: { email: grace.email } });
    const newSession = cookies(res).madauth_session.value;
    const session = (cookie: string) => app.request('/auth/session', { headers: { Cookie: `madauth_session=${cookie}` } });
    expect((await session(oldSession)).status).toBe(401);
    expect((await session(newSession)).status).toBe(200);
    expect((await signIn(app)).status).toBe(401);
    expect((await signIn(app, { password: 'new teapot sky!' })).status).toBe(200);
    expect(await (await post(app, '/auth/password/reset', { token, password: 'other password' })).json()).toMatchObject({
      error: 'link_invalid',
    });
  });

  it('A7: resets with the code, and also confirms an unverified e-mail address', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { code } = linkAndCode(hook.lastEmail());

    const res = await post(app, '/auth/password/reset', { email: grace.email, code, password: 'new teapot sky!' });

    expect(res.status).toBe(200);
    expect((await signIn(app, { password: 'new teapot sky!' })).status).toBe(200);
  });

  it('a reset ends an unused confirmation link', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    const { token: verifyToken } = linkAndCode(hook.lastEmail());
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { token } = linkAndCode(hook.lastEmail());

    expect((await post(app, '/auth/password/reset', { token, password: 'new teapot sky!' })).status).toBe(200);

    const res = await post(app, '/auth/email/verify', { token: verifyToken });
    expect(await res.json()).toMatchObject({ error: 'link_invalid' });
  });

  it('a weak new password does not use up the link', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { token } = linkAndCode(hook.lastEmail());

    expect(await (await post(app, '/auth/password/reset', { token, password: 'short' })).json()).toMatchObject({ error: 'weak_password' });
    expect((await post(app, '/auth/password/reset', { token, password: 'long enough' })).status).toBe(200);
  });

  it('A8: links and codes expire', async () => {
    const { app, hook } = passwordApp();
    await signUp(app);
    const verify = linkAndCode(hook.lastEmail());
    advance(VERIFY_TTL_MS + 60_000);
    expect(await (await post(app, '/auth/email/verify', { token: verify.token })).json()).toMatchObject({ error: 'link_invalid' });

    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const reset = linkAndCode(hook.lastEmail());
    advance(VERIFY_TTL_MS + 60_000 + RESET_TTL_MS + 60_000);
    expect(await (await post(app, '/auth/password/reset', { email: grace.email, code: reset.code, password: 'new teapot sky!' })).json()).toMatchObject({
      error: 'code_invalid',
    });
  });

  it('A9: only sends links to allowed pages', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);

    const res = await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: 'https://evil.example/x' });

    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: 'invalid_options' });
    expect(hook.emails()).toHaveLength(1);
  });

  it('A10: sends at most one e-mail per minute and account, and answers the same', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);

    const first = await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const second = await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const unknown = await post(app, '/auth/password/send-reset', { email: 'nobody@example.com', redirectTo: REDIRECT_TO });

    expect([first.status, second.status, unknown.status]).toEqual([202, 202, 202]);
    expect(hook.emails().filter((m) => m.type === 'email.send_password_reset')).toHaveLength(1);
  });

  it('A11: a code stops working after 5 wrong attempts', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { code, token } = linkAndCode(hook.lastEmail());
    const wrong = code === '000000' ? '111111' : '000000';

    for (let i = 0; i < 5; i++) {
      const res = await post(app, '/auth/password/reset', { email: grace.email, code: wrong, password: 'new teapot sky!' });
      expect(await res.json()).toMatchObject({ error: 'code_invalid' });
    }

    expect((await post(app, '/auth/password/reset', { email: grace.email, code, password: 'new teapot sky!' })).status).toBe(400);
    expect((await post(app, '/auth/password/reset', { token, password: 'new teapot sky!' })).status).toBe(400);
  });

  it('wrong codes are counted across e-mails: after 10 the codes stop working, the links do not', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    const newResetMail = async () => {
      advance(61_000 * (hook.emails().length + 1));
      await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
      return linkAndCode(hook.lastEmail());
    };
    const tryCode = (code: string) => post(app, '/auth/password/reset', { email: grace.email, code, password: 'new teapot sky!' });

    // Two e-mails with five guesses each.
    const answers: unknown[] = [];
    for (let mail = 0; mail < 2; mail++) {
      const { code } = await newResetMail();
      const wrong = code === '000000' ? '111111' : '000000';
      for (let i = 0; i < 5; i++) answers.push((await (await tryCode(wrong)).json()).error);
    }
    expect(answers).toEqual([...Array(9).fill('code_invalid'), 'codes_locked']);

    // Asking for another e-mail no longer buys new guesses: even its right code is refused.
    const third = await newResetMail();
    const locked = await tryCode(third.code);
    expect(locked.status).toBe(429);
    expect(await locked.json()).toEqual({ error: 'codes_locked', message: expect.stringContaining('Use the link') });

    // The link of that e-mail still works, and using it lets codes work again.
    expect((await post(app, '/auth/password/reset', { token: third.token, password: 'new teapot sky!' })).status).toBe(200);
    const fourth = await newResetMail();
    expect((await tryCode(fourth.code)).status).toBe(200);
  });

  it('a stranger signing up with someone else’s address gets 10 guesses, not 5 per e-mail', async () => {
    const { app, hook, store } = passwordApp();
    const guess = (code: string) => post(app, '/auth/email/verify', { email: grace.email, code });
    // The stranger signs up again and again to get new codes sent to the owner's inbox.
    let lastAnswer = '';
    for (let mail = 0; mail < 3; mail++) {
      advance(61_000 * (mail + 1));
      await signUp(app, { password: 'the stranger’s password' });
      const { code } = linkAndCode(hook.lastEmail());
      const wrong = code === '000000' ? '111111' : '000000';
      for (let i = 0; i < 5; i++) lastAnswer = (await (await guess(wrong)).json()).error;
    }
    expect(lastAnswer).toBe('codes_locked');
    expect((await store.findOne('user', { emailNormalized: grace.email }))?.wrongCodes).toBe(10);

    // The owner signs up themselves later: their link works and sets the count back.
    advance(61_000 * 10);
    await signUp(app);
    const { code, token } = linkAndCode(hook.lastEmail());
    expect((await guess(code)).status).toBe(429);
    expect((await post(app, '/auth/email/verify', { token })).status).toBe(200);
    expect((await store.findOne('user', { emailNormalized: grace.email }))?.wrongCodes).toBe(0);
    expect((await signIn(app)).status).toBe(200);
  });

  it('the lock lifts after an hour, the next one after two, and a right code starts over at an hour', async () => {
    const { app, hook, store } = passwordApp();
    await signUpVerified(app, hook);
    const user = async () => (await store.findOne('user', { emailNormalized: grace.email }))!;
    const newResetMail = async () => {
      advance(61_000);
      await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
      return linkAndCode(hook.lastEmail()).code;
    };
    const tryCode = async (code: string) => (await post(app, '/auth/password/reset', { email: grace.email, code, password: 'new teapot sky!' })).status;
    const tenWrong = async () => {
      for (let mail = 0; mail < 2; mail++) {
        const code = await newResetMail();
        for (let i = 0; i < 5; i++) await tryCode(code === '000000' ? '111111' : '000000');
      }
    };

    await tenWrong();
    expect(await user()).toMatchObject({ wrongCodes: 10, codeLocks: 1, codesLockedUntil: Date.now() + 60 * 60_000 });
    advance(58 * 60_000);
    expect(await tryCode(await newResetMail())).toBe(429);
    advance(60_000);
    // An hour after the tenth wrong code, ten more guesses; the next lock lasts two hours.
    await tenWrong();
    expect(await user()).toMatchObject({ wrongCodes: 10, codeLocks: 2, codesLockedUntil: Date.now() + 2 * 60 * 60_000 });
    advance(60 * 60_000);
    expect(await tryCode(await newResetMail())).toBe(429);
    advance(60 * 60_000);
    expect(await tryCode(await newResetMail())).toBe(200);
    expect(await user()).toMatchObject({ wrongCodes: 0, codeLocks: 0 });
  });

  it('a user locked before schema version 17 gets new guesses', async () => {
    const { app, hook, store } = passwordApp();
    await signUpVerified(app, hook);
    await store.update('user', { emailNormalized: grace.email }, { wrongCodes: 10, codesLockedUntil: null, codeLocks: null });
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { code } = linkAndCode(hook.lastEmail());

    expect((await post(app, '/auth/password/reset', { email: grace.email, code, password: 'new teapot sky!' })).status).toBe(200);
  });

  it('a right code sets the count of wrong codes back', async () => {
    const { app, hook, store } = passwordApp();
    await signUp(app);
    const { code } = linkAndCode(hook.lastEmail());
    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 4; i++) await post(app, '/auth/email/verify', { email: grace.email, code: wrong });
    expect((await store.findOne('user', { emailNormalized: grace.email }))?.wrongCodes).toBe(4);

    expect((await post(app, '/auth/email/verify', { email: grace.email, code })).status).toBe(200);

    expect((await store.findOne('user', { emailNormalized: grace.email }))?.wrongCodes).toBe(0);
  });

  it('A12: a new e-mail replaces the earlier link and code', async () => {
    const { app, hook } = passwordApp();
    await signUpVerified(app, hook);
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const first = linkAndCode(hook.lastEmail());
    advance(122_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const second = linkAndCode(hook.lastEmail());

    expect((await post(app, '/auth/password/reset', { token: first.token, password: 'new teapot sky!' })).status).toBe(400);
    expect((await post(app, '/auth/password/reset', { email: grace.email, code: first.code, password: 'new teapot sky!' })).status).toBe(400);
    expect((await post(app, '/auth/password/reset', { token: second.token, password: 'new teapot sky!' })).status).toBe(200);
  });
});

describe('changing the password', () => {
  const change = (app: ReturnType<typeof passwordApp>['app'], cookie: string, body: Record<string, unknown>) =>
    post(app, '/auth/password/change', body, { Cookie: `madauth_session=${cookie}` });
  const session = (app: ReturnType<typeof passwordApp>['app'], cookie: string) =>
    app.request('/auth/session', { headers: { Cookie: `madauth_session=${cookie}` } });

  it('changes it with the current one, ends the other sessions and keeps this one', async () => {
    const { app, hook } = passwordApp();
    const here = await signUpVerified(app, hook);
    const elsewhere = cookies(await signIn(app)).madauth_session.value;
    hook.calls.length = 0;

    const res = await change(app, here, { current: grace.password, password: 'new teapot sky!' });

    expect(res.status).toBe(200);
    const renewed = cookies(res).madauth_session.value;
    expect((await session(app, renewed)).status).toBe(200);
    expect((await session(app, here)).status).toBe(401);
    expect((await session(app, elsewhere)).status).toBe(401);
    expect((await signIn(app)).status).toBe(401);
    expect((await signIn(app, { password: 'new teapot sky!' })).status).toBe(200);
    expect(hook.calls[0]).toEqual({
      type: 'user.password_changed',
      data: { user: { id: expect.stringMatching(/^usr_/), email: grace.email, name: 'Grace Hopper' } },
    });
  });

  it('ends a reset link sent before', async () => {
    const { app, hook } = passwordApp();
    const cookie = await signUpVerified(app, hook);
    advance(61_000);
    await post(app, '/auth/password/send-reset', { email: grace.email, redirectTo: REDIRECT_TO });
    const { token } = linkAndCode(hook.lastEmail());

    expect((await change(app, cookie, { current: grace.password, password: 'new teapot sky!' })).status).toBe(200);

    expect(await (await post(app, '/auth/password/reset', { token, password: 'other password!' })).json()).toMatchObject({ error: 'link_invalid' });
    expect((await signIn(app, { password: 'new teapot sky!' })).status).toBe(200);
  });

  it('takes no recent sign-in, and does not make the session count as one', async () => {
    const { app, hook } = passwordApp();
    const cookie = await signUpVerified(app, hook);
    advance(3 * 60_000);

    const res = await change(app, cookie, { current: grace.password, password: 'new teapot sky!' });

    expect(res.status).toBe(200);
    const renewed = cookies(res).madauth_session.value;
    // A sensitive change still asks for a sign-in: the session keeps its sign-in time.
    expect(await (await post(app, '/auth/methods/remove', { id: 'acc_none' }, { Cookie: `madauth_session=${renewed}` })).json()).toMatchObject({
      error: 'reauth_required',
    });
  });

  it('refuses a wrong current password, and counts it like a sign-in', async () => {
    const { app, hook } = passwordApp();
    const cookie = await signUpVerified(app, hook);

    for (let i = 0; i < 5; i++) {
      expect(await (await change(app, cookie, { current: 'wrong password', password: 'new teapot sky!' })).json()).toMatchObject({
        error: 'invalid_credentials',
      });
    }
    const locked = await change(app, cookie, { current: grace.password, password: 'new teapot sky!' });

    expect(locked.status).toBe(429);
    expect((await signIn(app)).status).toBe(429);
    advance(1_100);
    expect((await change(app, cookie, { current: grace.password, password: 'new teapot sky!' })).status).toBe(200);
  });

  it('refuses a weak new password before checking the current one', async () => {
    const { app, hook } = passwordApp();
    const cookie = await signUpVerified(app, hook);
    const check = vi.spyOn(passwordModule, 'verifyPassword');

    const res = await change(app, cookie, { current: grace.password, password: 'short' });

    expect(await res.json()).toMatchObject({ error: 'weak_password' });
    expect(check).not.toHaveBeenCalled();
    expect((await signIn(app)).status).toBe(200);
  });

  it('needs a session and a password', async () => {
    const { app } = passwordApp();
    const anonymous = await post(app, '/auth/password/change', { current: grace.password, password: 'new teapot sky!' });
    expect(await anonymous.json()).toMatchObject({ error: 'no_session' });

    const { nonce, cookie } = await getNonce(app);
    const google = cookies(await verify(app, await googleIdToken({ nonce }), cookie)).madauth_session.value;
    expect(await (await change(app, google, { current: 'anything at all', password: 'new teapot sky!' })).json()).toMatchObject({
      error: 'method_not_found',
    });
  });
});

describe('configuration', () => {
  it('A13: the password routes are off without a webhook that sends the e-mails', async () => {
    const app = testApp();

    expect((await post(app, '/auth/password/signin', grace)).status).toBe(404);
    expect(await (await app.request('/auth/config')).json()).toMatchObject({ password: null });
  });

  it('reports the password policy and works without Google', async () => {
    const { app } = passwordApp({ google: undefined });

    expect(await (await app.request('/auth/config')).json()).toEqual({
      google: null,
      github: null,
      password: { minLength: 8, minScore: 2, secondFactor: 'none' },
      authenticator: null,
      email: { verification: true, change: true, signInHint: 'all' },
      // The test receiver asks for every type, email.send_signin_link and sms.send_code included: the e-mail link and SMS codes are configured and on.
      emailLink: { secondFactor: 'none' },
      sms: true,
      passkey: null,
      providers: [],
    });
    expect((await app.request('/auth/providers/google/nonce', { method: 'POST', headers: { Origin: APP_ORIGIN } })).status).toBe(404);
  });
});

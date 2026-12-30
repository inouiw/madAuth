import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './index.js';
import { Madauth, takePendingEmailChange } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { Password } from './providers/password.js';
import { CHANGE_TOKEN, CODE, SERVER, fakeServer, grace, resetAll, settle } from './test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
});
afterEach(resetAll);

function login(): MadauthLogin {
  return document.querySelector('madauth-login')!;
}

function $<T extends Element = HTMLElement>(selector: string): T | null {
  return login().shadowRoot!.querySelector<T>(selector);
}

/** The text of an element, with the whitespace of the template collapsed. */
function text(selector: string): string {
  return $(selector)!.textContent.replace(/\s+/g, ' ').trim();
}

function fill(name: string, value: string): void {
  $<HTMLInputElement>(`form input[name="${name}"]`)!.value = value;
}

async function submit(form: string): Promise<void> {
  $<HTMLFormElement>(`form.${form}`)!.requestSubmit();
  await settle();
}

async function click(selector: string): Promise<void> {
  $<HTMLButtonElement>(selector)!.click();
  await settle();
}

/** A server that lets users change their address, with Grace signed in. */
function changeServer() {
  const server = fakeServer();
  server.emailChange = true;
  server.user = grace;
  return server;
}

async function openMethods(): Promise<void> {
  await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
  void Madauth.showManageSignInMethodsDialog();
  await settle();
}

describe('changing the e-mail address', () => {
  it('EC1: the methods view shows the address; "Change" sends a code to the new one, and the code changes it', async () => {
    const server = changeServer();
    await openMethods();

    expect(text('[data-row="address"] .hint')).toBe('grace@example.com');
    await click('[data-row="address"] [data-action="change-email"]');
    expect(text('h2')).toBe('Change email address');

    fill('newEmail', 'grace@example.com');
    await submit('change-email');
    expect(text('.notice.error')).toBe('This is your email address already.');

    fill('newEmail', 'grace@new.example');
    await submit('change-email');
    expect(server.mails.at(-1)).toEqual({ purpose: 'change', to: 'grace@new.example', redirectTo: location.href.split('#')[0] });
    expect(text('p.lead')).toContain('grace@new.example');

    fill('code', '000000');
    await submit('code');
    expect(text('.notice.error')).toBe('The code is wrong or has expired.');

    fill('code', CODE);
    await submit('code');
    expect(text('h2')).toBe('Sign-in and security');
    expect(text('.notice')).toBe('Your email address is now grace@new.example.');
    expect(text('[data-row="address"] .hint')).toBe('grace@new.example');
    expect(Madauth.currentUser?.email).toBe('grace@new.example');
    expect(server.mails.at(-1)).toMatchObject({ purpose: 'changed', to: 'grace@example.com' });
  });

  it('EC2: an address another account has gets the same answer, and its owner an e-mail', async () => {
    const server = changeServer();
    server.accounts.set('ada@example.com', { password: 'x', verified: true });
    await openMethods();
    await click('[data-action="change-email"]');
    fill('newEmail', 'ada@example.com');
    await submit('change-email');

    expect(text('p.lead')).toContain('ada@example.com');
    expect(server.mails.at(-1)).toMatchObject({ purpose: 'registered', to: 'ada@example.com' });
  });

  it('EC3: without the server offering it there is no "Change", and the calls fail with flow_not_enabled', async () => {
    const server = changeServer();
    server.emailChange = false;
    await openMethods();

    expect(text('[data-row="address"] .hint')).toBe('grace@example.com');
    expect($('[data-action="change-email"]')).toBeNull();
    expect(Madauth.email.changeable).toBe(false);
    const result = await Madauth.email.change({ email: 'grace@new.example' });
    expect(result).toMatchObject({ isSuccess: false, error: { code: 'flow_not_enabled' } });
    expect(server.requests.some((r) => r.url.includes('/auth/email/change'))).toBe(false);
  });

  it('EC4: the link in the e-mail changes the address and opens the methods view where the user is signed in', async () => {
    const server = changeServer();
    server.pendingChange = { from: 'grace@example.com', to: 'grace@new.example' };
    history.replaceState(null, '', `/page#madauth_change=${CHANGE_TOKEN}`);
    const result = await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    await settle();

    expect(result).toMatchObject({ isSuccess: true, emailChanged: 'grace@new.example' });
    expect(location.hash).toBe('');
    expect(Madauth.currentUser?.email).toBe('grace@new.example');
    expect(text('h2')).toBe('Sign-in and security');
    expect(text('.notice')).toBe('Your email address is now grace@new.example.');
  });

  it('EC5: at a browser where nobody is signed in the link opens the sign-in; a used link is reported', async () => {
    const server = changeServer();
    server.user = null;
    server.pendingChange = { from: 'grace@example.com', to: 'grace@new.example' };
    history.replaceState(null, '', `/page#madauth_change=${CHANGE_TOKEN}`);
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    await settle();

    expect(text('h2')).toBe('Sign in');
    expect(text('.notice')).toBe('Your email address is now grace@new.example. Sign in with it.');
    expect($<HTMLInputElement>('input[name="email"]')!.value).toBe('grace@new.example');
    expect(server.accounts.has('grace@new.example')).toBe(true);

    resetAll();
    fakeServer().emailChange = true;
    history.replaceState(null, '', `/page#madauth_change=${CHANGE_TOKEN}`);
    const again = await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    await settle();
    expect(again).toMatchObject({ isSuccess: false, error: { code: 'link_invalid' } });
    expect(text('.notice.error')).toBe('This link is invalid or has expired. Please ask for a new email.');
  });

  it('EC7: asking long after signing in asks to sign in again, which starts empty, not with the new address', async () => {
    const server = changeServer();
    server.staleSignIn = true;
    await openMethods();
    await click('[data-action="change-email"]');
    $<HTMLInputElement>('#new-email')!.value = 'grace@new.example';
    await submit('change-email');

    expect(text('.notice.error')).toContain('For your security, sign in again to change your email address.');
    await click('[data-action="sign-in-again"]');
    expect(text('h2')).toBe('Sign in');
    expect($<HTMLInputElement>('input[name="email"]')!.value).not.toBe('grace@new.example');
    expect(server.mails).toEqual([]);
  });

  it('EC8: with ui: \'custom\' the link\'s outcome is only the result: nothing is left for a dialog', async () => {
    const server = changeServer();
    server.pendingChange = { from: 'grace@example.com', to: 'grace@new.example' };
    history.replaceState(null, '', `/page#madauth_change=${CHANGE_TOKEN}`);
    const result = await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()], ui: 'custom' });
    await settle();

    expect(result).toMatchObject({ isSuccess: true, emailChanged: 'grace@new.example' });
    expect(takePendingEmailChange()).toBeUndefined();
  });

  it('EC6: an admin resets a user\'s sign-in with a new address', async () => {
    const server = fakeServer();
    server.user = { id: 'usr_admin', email: 'admin@example.com', claims: { roles: ['admin'] } };
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });

    const result = await Madauth.admin.resetSignIn('grace@example.com', { newEmail: 'grace@new.example' });
    expect(result.isSuccess).toBe(true);
    expect(server.requests.at(-1)?.body).toEqual({ email: 'grace@example.com', newEmail: 'grace@new.example' });
    expect(server.accounts.get('grace@new.example')).toMatchObject({ verified: false });
    expect(server.accounts.has('grace@example.com')).toBe(false);
  });
});

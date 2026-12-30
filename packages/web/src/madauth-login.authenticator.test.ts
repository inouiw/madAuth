import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './index.js';
import { Madauth } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { GoogleFedcm } from './providers/google-fedcm.js';
import { GoogleRedirect } from './providers/google-redirect.js';
import { Password } from './providers/password.js';
import type { SignInProvider } from './providers/provider.js';
import { Authenticator } from './providers/authenticator.js';
import { CODE, RECOVERY_CODES, SERVER, ada, fakeGis, fakeServer, grace, resetAll, settle } from './test-helpers.js';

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

function $$(selector: string): Element[] {
  return [...login().shadowRoot!.querySelectorAll(selector)];
}

/** The text of an element, with the whitespace of the template collapsed. */
function text(selector: string): string {
  return $(selector)!.textContent.replace(/\s+/g, ' ').trim();
}

function fill(values: Record<string, string>): void {
  for (const [name, value] of Object.entries(values)) {
    const input = $<HTMLInputElement>(`form input[name="${name}"]`);
    if (!input) throw new Error(`No field ${name}`);
    input.value = value;
  }
}

async function submit(form: string): Promise<void> {
  $<HTMLFormElement>(`form.${form}`)!.requestSubmit();
  await settle();
}

async function click(selector: string): Promise<void> {
  $<HTMLButtonElement>(selector)!.click();
  await settle();
}

const credentials = { email: 'grace@example.com', password: 'correct horse battery' };

/** Opens the dialog; resolves to the pending signIn() result. */
async function openDialog(providers: SignInProvider[] = [new Password(), new Authenticator()]) {
  await Madauth.initialize({ serverUrl: SERVER, providers });
  const result = Madauth.showSignInDialog();
  await settle();
  return result;
}

describe('<madauth-login> and the authenticator app on its own', () => {
  it('D8: lists the app alone without an "Other ways to sign in" heading', async () => {
    const server = fakeServer();
    server.methods.authenticator = true;
    void openDialog([new Authenticator()]);
    await settle();

    expect($('[data-method="authenticator"]')).not.toBeNull();
    expect($('.others h3')).toBeNull();
    expect($('form.signin')).toBeNull();
  });

  it('D8: lists the app only when it signs in on its own, and shows its form', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    // With the provider, but the app as a second factor only: not a way to sign in.
    void openDialog();
    await settle();
    expect($('[data-method="authenticator"]')).toBeNull();
    login().close();
    // Without the provider as well.
    void openDialog([new Password()]);
    await settle();
    expect($('[data-method="authenticator"]')).toBeNull();
    login().close();
    await settle();

    server.methods.authenticator = true;
    void openDialog();
    await settle();
    fill({ email: 'grace@example.com' });
    await click('[data-method="authenticator"]');

    expect(text('h2')).toBe('Authenticator app');
    expect($<HTMLInputElement>('form.authenticator input[name="email"]')!.value).toBe('grace@example.com');
    const code = $<HTMLInputElement>('form.authenticator input[name="code"]')!;
    expect(code.getAttribute('autocomplete')).toBe('off');
    expect(code.getAttribute('inputmode')).toBe('numeric');
    // The code-autocomplete attribute opts into one-time-code; removing it is back to off.
    login().setAttribute('code-autocomplete', 'one-time-code');
    await settle();
    expect($('form.authenticator input[name="code"]')!.getAttribute('autocomplete')).toBe('one-time-code');
    login().removeAttribute('code-autocomplete');
    await settle();
    expect($('form.authenticator input[name="code"]')!.getAttribute('autocomplete')).toBe('off');
    expect(text('form.authenticator .hint')).toBe('Enter the 6-digit code from your authenticator app.');
    expect(text('form.authenticator .submit')).toBe('Sign in');
    await click('[data-action="toggle-recovery"]');
    expect($('form.authenticator input[name="recoveryCode"]')).not.toBeNull();
    expect($('form.authenticator input[name="code"]')).toBeNull();
    expect(text('[data-action="toggle-recovery"]')).toBe('Use the authenticator app instead');
    await click('[data-action="back"]');
    expect(text('h2')).toBe('Sign in');
    expect($<HTMLInputElement>('form.signin input[name="email"]')!.value).toBe('grace@example.com');
  });

  it('D9: signs in with the e-mail address and the code, and shows the errors', async () => {
    const server = fakeServer();
    server.methods.authenticator = true;
    server.authenticators.add('grace@example.com');
    server.recoveryCodes.set('grace@example.com', [...RECOVERY_CODES]);
    const result = openDialog();
    const onSignedIn = vi.fn();
    await settle();
    login().addEventListener('madauth-signed-in', (e) => onSignedIn(e.detail));
    await click('[data-method="authenticator"]');

    fill({ email: 'grace@example.com', code: '000000' });
    await submit('authenticator');
    expect($('[part="error"]')!.dataset.code).toBe('invalid_credentials');
    expect(text('[part="error"]')).toContain('Email or code is wrong. To sign in with an authenticator app, set it up first');
    expect($<HTMLDialogElement>('dialog')!.open).toBe(true);
    server.locked = true;
    await submit('authenticator');
    expect(text('[part="error"]')).toContain('Try again in 30 seconds');
    server.locked = false;

    fill({ email: 'grace@example.com', code: '123 456' });
    await submit('authenticator');

    expect(await result).toEqual({ isSuccess: true, user: grace });
    expect(onSignedIn).toHaveBeenCalledWith({ method: 'authenticator', user: grace });
    expect($<HTMLDialogElement>('dialog')!.open).toBe(false);
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/authenticator/signin`, body: { email: 'grace@example.com', code: CODE } });

    // A recovery code, next time.
    const again = Madauth.showSignInDialog();
    await settle();
    await click('[data-method="authenticator"]');
    await click('[data-action="toggle-recovery"]');
    fill({ email: 'grace@example.com', recoveryCode: RECOVERY_CODES[0] });
    await submit('authenticator');
    expect(await again).toEqual({ isSuccess: true, user: grace });
  });

  it('D15: creates an account with the app alone: the address is confirmed, the app set up, the codes shown', async () => {
    const server = fakeServer();
    server.methods.authenticator = true;
    const result = openDialog();
    const onSignedIn = vi.fn();
    await settle();
    login().addEventListener('madauth-signed-in', (e) => onSignedIn(e.detail));
    await click('[data-method="authenticator"]');
    await click('[data-action="signup"]');

    expect(text('h2')).toBe('Create account');
    expect($('form.signup input[name="password"]')).toBeNull();
    expect(text('.hint')).toBe('You will set up your authenticator app after confirming your email address.');
    fill({ email: 'new@example.com', name: 'New User' });
    await submit('signup');
    expect(text('h2')).toBe('Check your inbox');
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/authenticator/signup`, body: { email: 'new@example.com', name: 'New User' } });
    await click('[data-action="resend"]');
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/email/send-verification` });
    fill({ code: CODE });
    await submit('code');

    expect(text('h2')).toBe('Set up authenticator app');
    expect(text('.lead')).toContain('Signing in requires an authenticator app');
    expect($('[part="qr"]')).not.toBeNull();
    fill({ code: CODE });
    await submit('authenticator-setup');
    expect(text('h2')).toBe('Save your recovery codes');
    // A view without a field: the focus moves to its heading.
    expect(login().shadowRoot!.activeElement).toBe($('h2'));
    expect($$('[part="codes"] li').map((li) => li.textContent!.trim())).toEqual(RECOVERY_CODES);
    await click('[data-action="saved"]');

    const user = { id: 'usr_new', email: 'new@example.com', name: 'New User' };
    expect(await result).toEqual({ isSuccess: true, user });
    expect(onSignedIn).toHaveBeenCalledWith({ method: 'authenticator', user });
    expect($<HTMLDialogElement>('dialog')!.open).toBe(false);
  });
});

describe('<madauth-login> and the second step', () => {
  it('D10: a password sign-in goes on with the code from the app, or a recovery code', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.authenticators.add('grace@example.com');
    server.recoveryCodes.set('grace@example.com', [...RECOVERY_CODES]);
    const result = openDialog();
    const onSignedIn = vi.fn();
    await settle();
    login().addEventListener('madauth-signed-in', (e) => onSignedIn(e.detail));

    fill(credentials);
    await submit('signin');

    expect(text('h2')).toBe('Enter your code');
    expect(text('.lead')).toBe('Enter the code from your authenticator app to finish signing in.');
    expect($('form.authenticator-code input[name="code"]')!.getAttribute('autocomplete')).toBe('off');
    expect($('[part="error"]')).toBeNull();
    expect(Madauth.currentUser).toBeNull();
    fill({ code: '000000' });
    await submit('authenticator-code');
    expect($('[part="error"]')!.dataset.code).toBe('code_invalid');
    expect($<HTMLDialogElement>('dialog')!.open).toBe(true);
    await click('[data-action="toggle-recovery"]');
    fill({ recoveryCode: RECOVERY_CODES[2] });
    await submit('authenticator-code');

    expect(await result).toEqual({ isSuccess: true, user: grace });
    expect(onSignedIn).toHaveBeenCalledWith({ method: 'password', user: grace });
    expect($<HTMLDialogElement>('dialog')!.open).toBe(false);

    // The sign-in expired meanwhile: back to the start, with the reason.
    void Madauth.showSignInDialog();
    await settle();
    fill(credentials);
    await submit('signin');
    server.challenge = undefined;
    fill({ code: CODE });
    await submit('authenticator-code');
    expect(text('h2')).toBe('Sign in');
    expect($('[part="error"]')!.dataset.code).toBe('challenge_expired');
    expect(text('[part="error"]')).toBe('The sign-in took too long. Please sign in again.');
  });

  it('D11: a required policy makes the sign-in set the app up first, with the QR code and the recovery codes', async () => {
    const server = fakeServer();
    server.policy.password = 'required';
    const result = openDialog();
    const onSignedIn = vi.fn();
    await settle();
    login().addEventListener('madauth-signed-in', (e) => onSignedIn(e.detail));

    fill(credentials);
    await submit('signin');

    expect(text('h2')).toBe('Set up authenticator app');
    expect(text('.lead')).toContain('Signing in requires an authenticator app');
    const qr = $<SVGElement>('[part="qr"]')!;
    expect(qr.tagName.toLowerCase()).toBe('svg');
    expect(qr.querySelector('path')!.getAttribute('d')).toMatch(/^M0 0h1v1h-1z/);
    expect(qr.getAttribute('aria-label')).toBe('QR code for your authenticator app');
    expect(text('.secret')).toBe('JBSW Y3DP EHPK 3PXP');
    expect(login().shadowRoot!.activeElement).toBe($('form.authenticator-setup input[name="code"]'));
    expect($('form.authenticator-setup input[name="code"]')!.getAttribute('autocomplete')).toBe('off');
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/authenticator/setup` });

    fill({ code: '000000' });
    await submit('authenticator-setup');
    expect($('[part="error"]')!.dataset.code).toBe('code_invalid');
    expect($('[part="qr"]')).not.toBeNull();
    fill({ code: CODE });
    await submit('authenticator-setup');

    expect(text('h2')).toBe('Save your recovery codes');
    expect($$('[part="codes"] li')).toHaveLength(10);
    expect(onSignedIn).not.toHaveBeenCalled();
    await click('[data-action="saved"]');
    expect(await result).toEqual({ isSuccess: true, user: grace });
    expect(onSignedIn).toHaveBeenCalledWith({ method: 'password', user: grace });
    expect($<HTMLDialogElement>('dialog')!.open).toBe(false);
  });

  it('D16: Google asks for the code too, through the button, One Tap, and the redirect flow', async () => {
    const server = fakeServer();
    server.policy.google = 'optional';
    server.authenticators.add('ada@example.com');
    const gis = fakeGis();
    const result = openDialog([new GoogleFedcm({ autoPrompt: false }), new Authenticator()]);
    await settle();

    gis.signIn();
    await settle();

    expect(text('h2')).toBe('Enter your code');
    fill({ code: CODE });
    await submit('authenticator-code');
    expect(await result).toEqual({ isSuccess: true, user: ada });

    // One Tap, outside the dialog: the dialog opens by itself on the code step.
    await Madauth.signOut();
    login().remove();
    await Madauth.initialize({ serverUrl: SERVER, providers: [new GoogleFedcm(), new Authenticator()] });
    await settle();
    gis.signIn();
    await settle();
    expect(document.querySelector('madauth-login')).not.toBeNull();
    expect($<HTMLDialogElement>('dialog')!.open).toBe(true);
    expect(text('h2')).toBe('Enter your code');
    fill({ code: CODE });
    await submit('authenticator-code');
    expect(Madauth.currentUser).toEqual(ada);

    // Back from the redirect flow with the first step done.
    await Madauth.signOut();
    login().remove();
    server.codeFlow = true;
    server.challenge = { email: 'ada@example.com', next: 'authenticator', method: 'google', factors: ['authenticator'] };
    history.replaceState(null, '', '/page?x=1#madauth_next=authenticator');
    await Madauth.initialize({ serverUrl: SERVER, providers: [new GoogleRedirect(), new Authenticator()] });
    await settle();
    expect(location.href).toBe('https://app.example.com/page?x=1');
    expect($<HTMLDialogElement>('dialog')!.open).toBe(true);
    expect(text('h2')).toBe('Enter your code');
    fill({ code: CODE });
    await submit('authenticator-code');
    expect(Madauth.currentUser).toEqual(ada);
  });
});

describe('Madauth.showSetUpAuthenticatorDialog', () => {
  it('D12: shows the QR code and the key, turns the app on with the first code, and shows the recovery codes once', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.user = grace;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });
    const onEnabled = vi.fn();
    const onCancel = vi.fn();

    const result = Madauth.showSetUpAuthenticatorDialog();
    await settle();
    login().addEventListener('madauth-authenticator-enabled', (e) => onEnabled(e.detail));
    login().addEventListener('madauth-cancel', onCancel);

    expect($<HTMLDialogElement>('dialog')!.open).toBe(true);
    expect(text('h2')).toBe('Set up authenticator app');
    expect(text('.lead')).toBe('Scan this QR code with your authenticator app (e.g. Google Authenticator or 1Password), then enter the code it shows.');
    expect(text('.hint')).toBe('From then on, signing in with a password also asks for a code from the app.');
    expect($('[part="qr"] path')).not.toBeNull();
    expect(text('.secret')).toBe('JBSW Y3DP EHPK 3PXP');
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/authenticator/setup` });

    fill({ code: '000000' });
    await submit('authenticator-setup');
    expect($('[part="error"]')!.dataset.code).toBe('code_invalid');
    expect($('[part="qr"]')).not.toBeNull();
    // The setup expired: the key is gone, and "Start again" gets a new one.
    server.authenticatorSetup = undefined;
    fill({ code: CODE });
    await submit('authenticator-setup');
    expect($('[part="error"]')!.dataset.code).toBe('setup_expired');
    expect($('[part="qr"]')).toBeNull();
    await click('[data-action="restart-setup"]');
    expect($('[part="error"]')).toBeNull();
    expect($('[part="qr"]')).not.toBeNull();

    fill({ code: CODE });
    await submit('authenticator-setup');
    expect(text('h2')).toBe('Save your recovery codes');
    expect($$('[part="codes"] li').map((li) => li.textContent!.trim())).toEqual(RECOVERY_CODES);
    await click('[data-action="saved"]');

    expect(await result).toEqual({ isSuccess: true, recoveryCodes: RECOVERY_CODES });
    expect(onEnabled).toHaveBeenCalledWith({ recoveryCodes: RECOVERY_CODES });
    expect(onCancel).not.toHaveBeenCalled();
    expect($<HTMLDialogElement>('dialog')!.open).toBe(false);
    expect(server.authenticators.has('grace@example.com')).toBe(true);
  });

  it('D12: closing the recovery codes counts as having seen them; the app is on either way', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.methods.authenticator = true;
    server.user = grace;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });

    const result = Madauth.showSetUpAuthenticatorDialog();
    await settle();
    expect(text('.hint')).toBe('From then on, signing in with a password also asks for a code from the app.');
    // The app signs in on its own on this server, but only for people who signed up with it: for Grace it is a step of her password.
    expect($$('.hint').map((hint) => hint.textContent!.trim())).not.toContain('You can then sign in with your email address and a code from the app.');
    fill({ code: CODE });
    await submit('authenticator-setup');
    await click('.close');

    expect(await result).toEqual({ isSuccess: true, recoveryCodes: RECOVERY_CODES });
    // A later sign-in starts clean.
    void Madauth.showSignInDialog();
    await settle();
    expect(text('h2')).toBe('Sign in');
    expect($('[part="qr"]')).toBeNull();
    expect($('[part="error"]')).toBeNull();
  });

  it('D12: names the methods that ask for the code as in a sentence, not as their buttons', async () => {
    const server = fakeServer();
    server.policy.google = 'optional';
    server.policy.password = 'optional';
    server.user = grace;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });

    void Madauth.showSetUpAuthenticatorDialog();
    await settle();
    expect(text('.hint')).toBe('From then on, signing in with Google or a password also asks for a code from the app.');
    Madauth.setLocale('de');
    await login().updateComplete;
    expect(text('.hint')).toBe('Die Anmeldung mit Google oder einem Passwort fragt dann zusätzlich nach einem Code aus der App.');
  });

  it('D13: is cancelled by the link and the cross, and refuses when it can not open', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });
    expect(await Madauth.showSetUpAuthenticatorDialog()).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
    expect(document.querySelector('madauth-login')).toBeNull();

    server.user = grace;
    await Madauth.getSession();
    const cancelled = Madauth.showSetUpAuthenticatorDialog();
    await settle();
    await click('[data-action="cancel"]');
    expect(await cancelled).toMatchObject({ isSuccess: false, error: { code: 'cancelled' } });
    const crossed = Madauth.showSetUpAuthenticatorDialog();
    await settle();
    await click('.close');
    expect(await crossed).toMatchObject({ isSuccess: false, error: { code: 'cancelled' } });

    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()], ui: 'custom' });
    expect(await Madauth.showSetUpAuthenticatorDialog()).toMatchObject({ isSuccess: false, error: { code: 'invalid_options', message: expect.stringContaining('startSetup') } });
    // With the app switched off on the server there is nothing to set up; the provider is not what decides.
    fakeServer();
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });
    expect(await Madauth.showSetUpAuthenticatorDialog()).toMatchObject({ isSuccess: false, error: { code: 'flow_not_enabled', message: expect.stringContaining('switched off') } });
  });

  it('D14: a session that ended meanwhile is reported in the dialog', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.user = grace;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });
    server.user = null;

    const result = Madauth.showSetUpAuthenticatorDialog();
    await settle();

    expect($('[part="error"]')!.dataset.code).toBe('no_session');
    expect(text('[part="error"]')).toBe('You are not signed in. Please sign in first.');
    expect($('[part="qr"]')).toBeNull();
    // The caller learns it too, instead of waiting for the dialog to be closed.
    expect(await result).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
  });

  it('D17: replacing an app asks for a code from the current one first', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.user = grace;
    server.authenticators.add('grace@example.com');
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });

    const result = Madauth.showSetUpAuthenticatorDialog();
    await settle();

    expect(text('h2')).toBe('Enter your code');
    expect(text('.lead')).toBe('Enter the code from your current authenticator app, or a recovery code, to replace it with a new one.');
    expect($('[part="qr"]')).toBeNull();
    fill({ code: '000000' });
    await submit('authenticator-code');
    expect($('[part="error"]')!.dataset.code).toBe('code_invalid');
    fill({ code: CODE });
    await submit('authenticator-code');
    expect(text('h2')).toBe('Set up authenticator app');
    expect($('[part="qr"]')).not.toBeNull();
    expect($('[part="error"]')).toBeNull();
    fill({ code: CODE });
    await submit('authenticator-setup');
    await click('.close');
    expect(await result).toEqual({ isSuccess: true, recoveryCodes: RECOVERY_CODES });
  });
});

describe('the setup with a sign-in that is no longer recent', () => {
  it('D14: asks to sign in again, then starts the setup where it was', async () => {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.user = grace;
    server.staleSignIn = true;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });

    void Madauth.showSetUpAuthenticatorDialog();
    await settle();
    expect($('[part="error"]')!.dataset.code).toBe('reauth_required');
    expect($('[part="qr"]')).toBeNull();
    await click('[data-action="sign-in-again"]');
    expect(text('h2')).toBe('Sign in');
    server.staleSignIn = false;
    fill(credentials);
    await submit('signin');

    expect(text('h2')).toBe('Set up authenticator app');
    expect($('[part="qr"] path')).not.toBeNull();
  });
});

describe('the app in the methods dialog', () => {
  const NEW_CODES = '[data-row="recovery"] [data-action="new-codes"]';

  /** Grace, signed in with a password and the app, on the methods view. */
  async function openMethods(codesLeft = RECOVERY_CODES.length) {
    const server = fakeServer();
    server.policy.password = 'optional';
    server.user = grace;
    server.authenticators.add('grace@example.com');
    server.recoveryCodes.set('grace@example.com', RECOVERY_CODES.slice(0, codesLeft));
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator()] });
    const events: string[] = [];
    document.addEventListener('madauth-authenticator-enabled', (e) => events.push(e.type));
    void Madauth.showManageSignInMethodsDialog();
    await settle();
    return { server, events };
  }

  /** The same, with the app's view opened. */
  async function openApp() {
    const opened = await openMethods();
    await click('[data-factor="authenticator"] [data-action="manage-app"]');
    expect(text('h2')).toBe('Authenticator app');
    return opened;
  }

  it('D18: shows the recovery codes left, and makes new ones with a code from the app', async () => {
    const { server, events } = await openMethods();

    expect(text('.recovery h3')).toBe('Recovery');
    expect(text('[data-codes-left]')).toBe('10 left.');
    expect($('[part="warning"]')).toBeNull();
    await click(NEW_CODES);
    expect(text('h2')).toBe('New recovery codes');
    expect(text('.lead')).toBe('Enter a code from your app. Your current recovery codes stop working.');
    fill({ code: '000000' });
    await submit('authenticator-confirm');
    expect($('[part="error"]')!.dataset.code).toBe('code_invalid');
    fill({ code: CODE });
    await submit('authenticator-confirm');

    expect(text('h2')).toBe('Save your recovery codes');
    const fresh = server.recoveryCodes.get('grace@example.com')!;
    expect($$('[part="codes"] code').map((code) => code.textContent)).toEqual(fresh);
    await click('[data-action="saved"]');
    expect(text('h2')).toBe('Sign-in and security');
    expect(text('.notice')).toBe('New recovery codes are ready. The old ones no longer work.');
    // The app is the same: no event says it was set up.
    expect(events).toEqual([]);
  });

  it('D18: closing the dialog on the new recovery codes says nothing about a new app either', async () => {
    const { events } = await openMethods();

    await click(NEW_CODES);
    fill({ code: CODE });
    await submit('authenticator-confirm');
    expect(text('h2')).toBe('Save your recovery codes');
    await click('.close');

    expect(events).toEqual([]);
  });

  it('D18: a count that can\'t be read is left out; new codes are still offered', async () => {
    const { server } = await openMethods();
    await click('[data-action="done"]');
    server.statusDown = true;
    void Madauth.showManageSignInMethodsDialog();
    await settle();

    expect($('[data-codes-left]')).toBeNull();
    expect($('[part="error"]')).toBeNull();
    expect($(NEW_CODES)).not.toBeNull();
  });

  it('D18: warns when few recovery codes are left', async () => {
    await openMethods(2);
    expect(text('[part="warning"]')).toBe('Only 2 recovery codes left. Get new ones, so you can still sign in if you lose your app.');

    await click('.close');
    await openMethods(0);
    expect(text('[part="warning"]')).toBe('No recovery codes left. Get new ones, so you can still sign in if you lose your app.');
  });

  it('D18: sets up a new app with a code from the current one', async () => {
    const { events } = await openApp();

    await click('[data-action="app-replace"]');
    expect(text('.lead')).toBe('Enter a code from your current app. The new one replaces it.');
    fill({ code: CODE });
    await submit('authenticator-confirm');
    expect(text('h2')).toBe('Set up authenticator app');
    expect($('[part="qr"]')).not.toBeNull();
    fill({ code: CODE });
    await submit('authenticator-setup');
    await click('[data-action="saved"]');

    expect(text('h2')).toBe('Sign-in and security');
    expect(text('.notice')).toBe('The new authenticator app is set up. The old one no longer works.');
    expect(events).toEqual(['madauth-authenticator-enabled']);
  });

  it('D18: removes the app with a recovery code; a policy that requires it keeps it', async () => {
    const { server } = await openApp();

    server.policy.password = 'required';
    await click('[data-action="app-remove"]');
    await click('[data-action="toggle-recovery"]');
    fill({ recoveryCode: RECOVERY_CODES[0] });
    await submit('authenticator-confirm');
    expect(text('[part="error"]')).toBe('Signing in requires a second factor, so it can’t be removed.');

    server.policy.password = 'optional';
    fill({ recoveryCode: RECOVERY_CODES[0] });
    await submit('authenticator-confirm');
    expect(text('h2')).toBe('Sign-in and security');
    expect(text('.notice')).toBe('Removed.');
    expect(server.authenticators.has('grace@example.com')).toBe(false);
    expect($('[data-factor="authenticator"]')!.dataset.configured).toBe('false');
    expect($('[data-section="recovery"]')).toBeNull();
  });

  it('D18: an action more than two minutes after signing in asks to sign in again, then comes back to it', async () => {
    const { server } = await openApp();
    server.staleSignIn = true;

    await click('[data-action="app-remove"]');
    fill({ code: CODE });
    await submit('authenticator-confirm');
    expect($('[part="error"]')!.dataset.code).toBe('reauth_required');
    await click('[data-action="sign-in-again"]');
    server.staleSignIn = false;
    fill(credentials);
    await submit('signin');
    // The password sign-in asks for the app's code, then goes back to the removal.
    fill({ code: CODE });
    await submit('authenticator-code');

    expect(text('h2')).toBe('Remove the app');
    fill({ code: CODE });
    await submit('authenticator-confirm');
    expect(text('.notice')).toBe('Removed.');
  });
});

import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import * as madauth from './index.js';
import { Madauth } from './madauth.js';
import { GoogleRedirect } from './providers/google-redirect.js';
import { SERVER, fakeServer, resetAll, settle } from './test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(resetAll);

describe('@madauth/web', () => {
  it('W7: exports exactly the public API', () => {
    expect(Object.keys(madauth).sort()).toEqual(
      ['EmailLink', 'GitHub', 'GoogleFedcm', 'GoogleRedirect', 'Madauth', 'MadauthImpersonationBanner', 'MadauthLogin', 'Passkey', 'Password', 'Authenticator', 'loginMethods'].sort(),
    );
    expect(Object.keys(madauth.Madauth).sort()).toEqual(
      [
        'admin',
        'apiKeys',
        'apple',
        'connections',
        'consent',
        'currentUser',
        'deleteAccount',
        'device',
        'email',
        'emailLink',
        'getSession',
        'github',
        'google',
        'impersonation',
        'initialize',
        'methods',
        'onAuthStateChanged',
        'passkey',
        'password',
        'provider',
        'secondFactor',
        'sessionReady',
        'sessions',
        'setLocale',
        'showAdminDialog',
        'showConsentDialog',
        'showDeviceApprovalDialog',
        'showManageApiKeysDialog',
        'showManageSignInMethodsDialog',
        'showSetUpAuthenticatorDialog',
        'showSetUpPasskeyDialog',
        'showSetUpSmsDialog',
        'showSignInDialog',
        'signOut',
        'sms',
        'sso',
        'tokens',
        'authenticator',
      ].sort(),
    );
    expect('tryOneTapSignIn' in madauth.Madauth).toBe(false);
  });

  it('H12: scopes each sign-in method’s actions', () => {
    expect(Object.keys(madauth.Madauth.password).sort()).toEqual(
      ['add', 'change', 'confirmReset', 'loadRating', 'pendingReset', 'policy', 'sendResetEmail', 'sendVerificationEmail', 'signIn', 'signUp', 'verifyEmail'].sort(),
    );
    expect(Object.keys(madauth.Madauth.google).sort()).toEqual(['nonce', 'renderButton', 'signIn']);
    expect(Object.keys(madauth.Madauth.apple).sort()).toEqual(['nonce', 'renderButton', 'signIn']);
    expectTypeOf(madauth.Madauth.apple).toEqualTypeOf<madauth.AppleApi>();
    expect(Object.keys(madauth.Madauth.github)).toEqual(['renderButton']);
    expect(Object.keys(madauth.Madauth.provider('gitlab')).sort()).toEqual(['addressSuggestion', 'renderButton', 'sendVerificationEmail', 'signIn', 'submitAddress', 'verifyEmail']);
    expectTypeOf(madauth.Madauth.provider('gitlab')).toEqualTypeOf<madauth.ProviderApi>();
    expect(Object.keys(madauth.Madauth.authenticator).sort()).toEqual(
      ['confirmSetup', 'newRecoveryCodes', 'pendingStep', 'policy', 'remove', 'sendVerificationEmail', 'signIn', 'signUp', 'startSetup', 'status', 'verify', 'verifyEmail'].sort(),
    );
    expect(Object.keys(madauth.Madauth.emailLink).sort()).toEqual(['add', 'policy', 'send', 'verify']);
    expect(Object.keys(madauth.Madauth.passkey).sort()).toEqual(['add', 'available', 'conditionalAvailable', 'pendingStep', 'policy', 'rename', 'sendVerificationEmail', 'signIn', 'signInAvailable', 'signUp', 'verify', 'verifyEmail']);
    expect(Object.keys(madauth.Madauth.methods).sort()).toEqual(['list', 'overview', 'remove']);
    expectTypeOf(madauth.Madauth.passkey).toEqualTypeOf<madauth.PasskeyApi>();
    expectTypeOf(madauth.Madauth.methods).toEqualTypeOf<madauth.MethodsApi>();
    expect(Object.keys(madauth.Madauth.sms).sort()).toEqual(['available', 'confirmSetup', 'pendingStep', 'remove', 'send', 'setUp', 'status', 'verify']);
    expectTypeOf(madauth.Madauth.password).toEqualTypeOf<madauth.PasswordApi>();
    expectTypeOf(madauth.Madauth.emailLink).toEqualTypeOf<madauth.EmailLinkApi>();
    expectTypeOf(madauth.Madauth.sms).toEqualTypeOf<madauth.SmsApi>();
    expectTypeOf(madauth.Madauth.google).toEqualTypeOf<madauth.GoogleApi>();
    expectTypeOf(madauth.Madauth.github).toEqualTypeOf<madauth.GitHubApi>();
    expectTypeOf(madauth.Madauth.authenticator).toEqualTypeOf<madauth.AuthenticatorApi>();
  });
});

describe('<madauth-login> with madAuth', () => {
  async function open() {
    const login = document.createElement('madauth-login');
    document.body.append(login);
    await login.open();
    await settle();
    return login;
  }

  it('W1: offers Google whenever the server has its redirect sign-in, whether or not the app passes the provider', async () => {
    const server = fakeServer();
    server.codeFlow = true;
    vi.spyOn(window.location, 'assign').mockImplementation(() => {});
    await Madauth.initialize({ serverUrl: SERVER, providers: [] });
    let login = await open();
    expect(login.shadowRoot!.querySelector('.google-slot button')).not.toBeNull();
    login.remove();

    // Switched off on the server, it isn't shown, passed or not.
    server.methods.google = false;
    await Madauth.initialize({ serverUrl: SERVER, providers: [] });
    login = await open();
    expect(login.shadowRoot!.querySelector('.google-slot')).toBeNull();
    login.remove();
    server.methods.google = true;

    await Madauth.initialize({ serverUrl: SERVER, providers: [new GoogleRedirect()] });
    login = await open();
    login.shadowRoot!.querySelector<HTMLButtonElement>('.google-slot button')!.click();
    await login.updateComplete;
    expect(login.shadowRoot!.querySelector('.notice')).toBeNull();
    expect(window.location.assign).toHaveBeenCalledOnce();
    // Methods without a provider are not listed.
    expect(login.shadowRoot!.querySelectorAll('[data-method]')).toHaveLength(0);
  });

  it('W5: shows and fires an error when madAuth is not initialized', async () => {
    const login = document.createElement('madauth-login');
    const onError = vi.fn();
    login.addEventListener('madauth-error', (e) => onError(e.detail));
    document.body.append(login);

    await login.open();

    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ code: 'not_initialized' }));
    const error = login.shadowRoot!.querySelector('[part="error"]')!;
    expect(error.getAttribute('role')).toBe('alert');
    expect(error.textContent).toContain('Sign-in is not set up on this page.');
  });
});

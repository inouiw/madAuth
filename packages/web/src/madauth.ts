import {
  CHANGE_LINK_PARAM,
  EXPIRY_COOKIE,
  REDIRECT_EMAIL_PARAM,
  REDIRECT_ERROR_PARAM,
  REDIRECT_FACTORS_PARAM,
  REDIRECT_LINKED_PARAM,
  REDIRECT_METHOD_PARAM,
  REDIRECT_NEXT_PARAM,
  SIGNIN_LINK_PARAM,
  VERIFY_LINK_PARAM,
} from './constants.js';
import { takeHashParam } from './hash.js';
import { request, type HttpResult, type RequestInit } from './http.js';
import { isBuiltInMethodId, type LoginMethodId } from './methods.js';
import { GitHub } from './providers/github.js';
import { GoogleRedirect } from './providers/google-redirect.js';
import { Apple } from './providers/apple.js';
import { Microsoft } from './providers/microsoft.js';
import { OpenIdConnect } from './providers/oidc.js';
import { methodName } from './providers/redirect.js';
import { FACTOR_STEPS, pendingStepOf, type DeletedAccount, type PendingStep, type ProviderContext, type ServerConfig, type SignInProvider } from './providers/provider.js';
import { fail, isSecondFactor, ok, toErrorCode, type MadauthError, type MadauthUser, type Result } from './result.js';
import type { Core } from './scopes/core.js';
import { createAdminApi } from './scopes/admin.js';
import { createSessionsApi } from './scopes/sessions.js';
import { createImpersonationApi } from './scopes/impersonation.js';
import { createDeviceApi } from './scopes/device.js';
import { createConnectionsApi, createConsentApi } from './scopes/connections.js';
import { createTokensApi } from './scopes/tokens.js';
import { createEmailApi } from './scopes/email-change.js';
import { createEmailLinkApi } from './scopes/email-link.js';
import { createGitHubApi } from './scopes/github.js';
import { createAppleApi } from './scopes/apple.js';
import { createGoogleApi } from './scopes/google.js';
import { createMethodsApi } from './scopes/methods.js';
import { createSecondFactorApi } from './scopes/second-factor.js';
import { createApiKeysApi } from './scopes/api-keys.js';
import { createPasskeyApi, type PasskeyInfo } from './scopes/passkey.js';
import { createPasswordApi } from './scopes/password.js';
import { createProviderApi, type ProviderApi } from './scopes/provider.js';
import { createSmsApi } from './scopes/sms.js';
import { createSsoApi } from './scopes/sso.js';
import { createAuthenticatorApi } from './scopes/authenticator.js';
import { coreStringsFor, type CoreStrings } from './strings-core.js';

export interface MadauthOptions {
  /** Base URL of the madAuth server. Default: the page's own origin (e.g. behind a reverse proxy). */
  serverUrl?: string;
  /** The sign-in methods to offer, e.g. `[new GoogleFedcm(), new Password(), new Authenticator()]`. */
  providers: SignInProvider[];
  /**
   * `'dialog'` (default): madAuth's sign-in dialog, opened with `Madauth.showSignInDialog()`; it also opens by itself
   * when the page was opened from a password reset link, when a sign-in goes on with a second step, or with
   * the error of a sign-in that failed outside it (a redirect, a link, One Tap) while nobody is signed in.
   * `'custom'`: your own login screen, built with `Madauth.password`, `Madauth.google`, `Madauth.github`,
   * `Madauth.provider(id)`, `Madauth.authenticator`, `Madauth.emailLink`, `Madauth.passkey`, `Madauth.sms` and `Madauth.methods`; the
   * dialog never opens. Such a page imports from `@madauth/web/client`, which leaves the dialog (and Lit) out.
   */
  ui?: 'dialog' | 'custom';
  /**
   * Language of the dialog and of the e-mails, as a BCP 47 tag such as `de` or `de-CH`. The dialog has
   * English and German texts; every other language shows English. Default: the page's `<html lang>`, then
   * the browser's language. Change it later with `Madauth.setLocale`.
   */
  locale?: string;
  /**
   * How the dialog describes the confirmation e-mail (`email.send_verification`) and the e-mail sign-in
   * (`email.send_signin_link`). It only changes the dialog's texts: madAuth still hands your webhook receiver
   * both the link and the code, and the receiver decides what the e-mail contains.
   * - `'link-and-code'` (default): the texts say to open the link in the e-mail or to enter its 6-digit code.
   * - `'code-only'`: for a receiver that leaves the link out and sends only the code, e.g. so that the user stays
   *   in the tab they started in. No text mentions a link, and the e-mail sign-in method is called "Email code".
   * The password reset's texts stay the same either way: they keep mentioning its link.
   */
  emailTexts?: EmailTexts;
}

/** How the dialog describes the e-mails that confirm an address or sign in, see {@link MadauthOptions.emailTexts}. */
export type EmailTexts = 'link-and-code' | 'code-only';

export interface SignInOptions {
  /** Fills the dialog's e-mail field, e.g. with the address from a link to your page. */
  email?: string;
  /**
   * The view the dialog opens on: `'signin'` (default) or `'signup'`, the "Create account" form, e.g. behind a
   * "Create a free account" button. `'signup'` opens the form the sign-in view's "Create account" link opens
   * (a password, else a passkey, else the authenticator app, as the server allows); where none of them signs
   * people up, only a provider's button (Google, GitHub) does, and the dialog opens on the sign-in view.
   */
  view?: 'signin' | 'signup';
}

/** A current code from the authenticator app, or a recovery code: needed once the app is set up. */
export type DeleteAccountOptions = { code: string } | { recoveryCode: string };

export type AuthStateListener = (user: MadauthUser | null) => void;

/**
 * What `initialize` resolves to: a {@link Result}, plus `leftOut`, the methods whose providers were left out
 * because the server doesn't offer them (see {@link Madauth.initialize}). It is there on a failure as well,
 * e.g. when a redirect sign-in failed although madAuth is ready; empty when nothing was left out. `linked`
 * is set when the page came back from a redirect that added a provider (Google, GitHub, an OpenID Connect
 * provider) to the signed-in user's methods (a button with `purpose: 'link'`); one that failed is the
 * failure, e.g. `account_taken`. `emailChanged` is the user's new address when the page was opened from the link
 * that confirms it (see `Madauth.email.change`); one that failed is the failure, e.g. `link_invalid` or `email_taken`.
 */
export type InitializeResult = Result & { leftOut: LoginMethodId[]; linked?: LoginMethodId; emailChanged?: string };

interface State {
  serverUrl: string;
  providers: Map<LoginMethodId, SignInProvider>;
  ui: 'dialog' | 'custom';
  emailTexts: EmailTexts;
  /** The server's public settings, once fetched. */
  config?: ServerConfig;
  /** Settles when `initialize` is done; a failure here means madAuth is not usable. */
  ready: Promise<Result>;
}

let state: State | undefined;
let generation = 0;
let user: MadauthUser | null = null;
let userKnown = false;
const listeners = new Set<AuthStateListener>();
/** A sign-in error that happened outside the dialog (e.g. the redirect flow), shown when it next opens. */
let pendingError: MadauthError | undefined;
/** A sign-in whose first step is done and that goes on with a second step. */
let pendingStep: PendingStep | undefined;
/** The outcome of the link that confirms a new address, shown when the dialog next opens. */
let pendingEmailChange: Result<{ email: string }> | undefined;
/** The locale from `initialize` or `setLocale`; without one the page's or the browser's language counts. */
let configuredLocale: string | undefined;
const localeListeners = new Set<() => void>();
/** Watches `<html lang>` once something follows the locale. */
let langObserver: MutationObserver | undefined;

function sameUser(a: MadauthUser | null, b: MadauthUser | null): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** How long before its expiry the session no longer counts as usable for a request, and is renewed first. */
const RENEW_BEFORE_MS = 60_000;

let renewing: Promise<boolean> | undefined;

/** When the session expires (milliseconds since 1970), or undefined if the server's cookie is not there. */
function sessionExpiry(): number | undefined {
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${EXPIRY_COOKIE}=(\\d+)`));
  return match ? Number(match[1]) * 1000 : undefined;
}

/** Asks the server for the session, which renews it if needed. One request serves all callers that wait. */
function renew(): Promise<boolean> {
  const before = user;
  renewing ??= Madauth.getSession()
    // An impersonation that is over goes on as the own session: a request meant for the other user must not.
    .then((result) => result.isSuccess && !(before?.actor && before.id !== result.user.id))
    .finally(() => (renewing = undefined));
  return renewing;
}

let impersonationTimer: ReturnType<typeof setTimeout> | undefined;

/** Asks for the session once an impersonation's time is over: the server answers with the actor's own. */
function watchImpersonation(next: MadauthUser | null): void {
  clearTimeout(impersonationTimer);
  const end = next?.actor?.expiresAt;
  // Ten seconds at least, so a browser whose clock is ahead of the server's doesn't ask all the time.
  if (end) impersonationTimer = setTimeout(checkImpersonation, Math.max(9_000, end - Date.now()) + 1000);
}

/** Without an answer (e.g. a laptop that just woke up, still offline), asks again: the page must not go on showing the other user. */
function checkImpersonation(): void {
  void Madauth.getSession().then((result) => {
    if (result.isSuccess || result.error.code === 'no_session' || !user?.actor) return;
    clearTimeout(impersonationTimer);
    impersonationTimer = setTimeout(checkImpersonation, 10_000);
  });
}

let tabs: BroadcastChannel | undefined;

/** The app's other tabs share the cookies: when one starts or ends an impersonation, all ask for the session. */
function followOtherTabs(): void {
  if (tabs || typeof BroadcastChannel === 'undefined') return;
  tabs = new BroadcastChannel('madauth-impersonation');
  tabs.onmessage = () => void Madauth.getSession();
}

function setUser(next: MadauthUser | null, notifyAlways = false): void {
  const changed = notifyAlways || !userKnown || !sameUser(user, next);
  const signedIn = next !== null && !sameUser(user, next);
  user = next;
  userKnown = true;
  watchImpersonation(next);
  if (signedIn) for (const provider of state?.providers.values() ?? []) provider.onSignedIn?.();
  if (!changed) return;
  for (const listener of [...listeners]) {
    try {
      listener(user);
    } catch (e) {
      console.error('[madauth] onAuthStateChanged listener failed', e);
    }
  }
}

function changeLocale(locale: string | undefined): void {
  configuredLocale = locale;
  for (const listener of [...localeListeners]) listener();
}

function logError<T extends object>(result: Result<T>): Result<T> {
  if (!result.isSuccess) console.error('[madauth]', result.error.code, result.error.message);
  return result;
}

/** The step an error stands for (see `secondStepOf`), with the method whose sign-in it is. */
function nextStepOf(error: MadauthError): PendingStep | undefined {
  return pendingStepOf(error, error.method || 'password');
}

/** A sign-in outside the dialog goes on with its second step: the dialog opens on that step. */
function continueSignIn(pending: PendingStep): void {
  stepPending(pending);
  openDialogSoon();
}

/** Whether the dialog is about to open by itself, so a page load with a reason or two opens it once. */
let dialogQueued = false;
/** The view it opens on: the user's methods win over the sign-in, for a reason that needs them. */
let queuedView: 'signin' | 'methods' = 'signin';

/** Opens madAuth's dialog by itself (with `ui: 'dialog'`) once madAuth is ready: on the sign-in, or on the user's methods. */
function openDialogSoon(view: 'signin' | 'methods' = 'signin'): void {
  if (state?.ui !== 'dialog') return;
  if (view === 'methods') queuedView = 'methods';
  if (dialogQueued) return;
  dialogQueued = true;
  void whenReady().then(() => {
    dialogQueued = false;
    const opening = queuedView;
    queuedView = 'signin';
    // Without the dialog (`@madauth/web/client`) there is nothing to open: say so, since nobody awaits this.
    if (!customElements.get('madauth-login')) {
      console.error('[madauth]', 'invalid_options', "madAuth's dialog would open now, but '@madauth/web/client' leaves it out: pass ui: 'custom' to Madauth.initialize and show your own screen, or import from '@madauth/web'.");
      return;
    }
    void (opening === 'methods' && user ? Madauth.showManageSignInMethodsDialog() : Madauth.showSignInDialog());
  });
}

/**
 * A sign-in goes on with the authenticator app. The server ended the session there was at this browser,
 * so whoever was signed in is signed out until the step is done (then the new session arrives).
 */
function stepPending(pending: PendingStep | null): void {
  pendingStep = pending ?? undefined;
  if (pending && user) setUser(null);
}

function validate(
  options: MadauthOptions | undefined,
): Result<{ serverUrl: string; providers: Map<LoginMethodId, SignInProvider>; ui: 'dialog' | 'custom'; emailTexts: EmailTexts; locale?: string }> {
  if (!options || !Array.isArray(options.providers)) {
    return fail('invalid_options', 'Madauth.initialize needs { providers: [...] }, e.g. [new GoogleFedcm()].');
  }
  const ui = options.ui ?? 'dialog';
  if (ui !== 'dialog' && ui !== 'custom') {
    return fail('invalid_options', `ui must be 'dialog' or 'custom' but is "${String(options.ui)}".`);
  }
  if (options.locale !== undefined && typeof options.locale !== 'string') {
    return fail('invalid_options', `locale must be a language tag such as 'de' or 'de-CH' but is "${String(options.locale)}".`);
  }
  const emailTexts = options.emailTexts ?? 'link-and-code';
  if (emailTexts !== 'link-and-code' && emailTexts !== 'code-only') {
    return fail('invalid_options', `emailTexts must be 'link-and-code' or 'code-only' but is "${String(options.emailTexts)}".`);
  }
  let serverUrl = location.origin;
  if (options.serverUrl !== undefined) {
    let url: URL;
    try {
      url = new URL(options.serverUrl);
    } catch {
      return fail('invalid_options', `serverUrl must be an absolute http(s) URL but is "${options.serverUrl}".`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return fail('invalid_options', `serverUrl must be an absolute http(s) URL but is "${options.serverUrl}".`);
    }
    serverUrl = `${url.origin}${url.pathname}`.replace(/\/+$/, '');
  }
  const providers = new Map<LoginMethodId, SignInProvider>();
  for (const provider of options.providers) {
    if (!provider || typeof provider.setup !== 'function') {
      return fail('invalid_options', 'providers must contain sign-in providers such as new GoogleFedcm().');
    }
    if (providers.has(provider.method)) {
      return fail('invalid_options', `Only one provider per sign-in method is allowed, but "${provider.method}" is registered twice.`);
    }
    providers.set(provider.method, provider);
  }
  return ok({ serverUrl, providers, ui, emailTexts, locale: options.locale });
}

/**
 * Opened from the link in a confirmation e-mail: confirms the address and signs the user in, or goes on
 * with the next step: a second factor, or setting up the app or the passkey the user signs up with. The
 * same for a sign-up with a password, one with the app and one with a passkey.
 */
async function handleVerifyLink(ctx: ProviderContext): Promise<void> {
  // The token is a secret: it leaves the address bar (and so the history) right away.
  const token = takeHashParam(VERIFY_LINK_PARAM);
  if (!token) return;
  const res = await ctx.request<{ user: MadauthUser }>('/auth/email/verify', { method: 'POST', body: { token } });
  if (res.ok) ctx.signedIn(res.data.user);
  else ctx.signInFailed(res.error);
}

/**
 * Opened from the link in a sign-in e-mail (the e-mail link method): signs the user in, or goes on with the
 * authenticator app. The token is a secret, so it leaves the address bar whether or not the method is in use.
 */
async function handleSignInLink(ctx: ProviderContext, providers: Map<LoginMethodId, SignInProvider>): Promise<void> {
  const token = takeHashParam(SIGNIN_LINK_PARAM);
  if (!token) return;
  if (!providers.has('email-link')) {
    console.warn('[madauth]', 'The page was opened from a sign-in link, but no EmailLink provider is passed to Madauth.initialize.');
    return;
  }
  const res = await ctx.request<{ user: MadauthUser }>('/auth/email-link/verify', { method: 'POST', body: { token } });
  if (res.ok) ctx.signedIn(res.data.user);
  else ctx.signInFailed(res.error);
}

/**
 * Opened from the link that confirms a new address: makes the change, and reads the session again, so a user
 * signed in at this browser shows the new address. Resolves to the outcome, or undefined without such a link.
 */
async function handleChangeLink(ctx: ProviderContext): Promise<Result<{ email: string }> | undefined> {
  const token = takeHashParam(CHANGE_LINK_PARAM);
  if (!token) return undefined;
  const body = { token, redirectTo: location.href.split('#')[0], locale: ctx.locale };
  const res = await ctx.request<{ email: string }>('/auth/email/change/confirm', { method: 'POST', body });
  // A failure is initialize's result, which logs it.
  if (!res.ok) return { isSuccess: false, error: res.error };
  const session = await ctx.request<{ user: MadauthUser }>('/auth/session');
  if (session.ok) setUser(session.data.user);
  return ok({ email: res.data.email });
}

/** The form of an OpenID Connect provider's id, as the server allows it. */
const OIDC_PROVIDER_ID = /^[a-z][a-z0-9-]{1,31}$/;

/**
 * Back from a redirect sign-in (Google's code flow, GitHub, an OpenID Connect provider): with its error, or
 * with the first step done and a second factor or its setup next. The server names the method next to
 * either; a server before 0.5 names none, and only Google had a redirect flow then. Or back from a redirect
 * that added the provider to the signed-in user's methods: resolves to which. The URL is tidied up either way.
 */
function handleRedirectReturn(ctx: ProviderContext): LoginMethodId | undefined {
  const linked = takeHashParam(REDIRECT_LINKED_PARAM);
  const error = takeHashParam(REDIRECT_ERROR_PARAM);
  const next = takeHashParam(REDIRECT_NEXT_PARAM);
  const named = (takeHashParam(REDIRECT_FACTORS_PARAM) ?? '').split(',').filter(isSecondFactor);
  const email = takeHashParam(REDIRECT_EMAIL_PARAM);
  const via = takeHashParam(REDIRECT_METHOD_PARAM);
  // Only the providers come back this way, also one switched off or removed meanwhile (an OpenID Connect
  // provider's id is none of madAuth's own methods); anything else counts as Google's.
  const isProvider = (id: string | null): id is string => id === 'google' || id === 'github' || (!!id && OIDC_PROVIDER_ID.test(id) && !isBuiltInMethodId(id) && id !== 'sms');
  if (isProvider(linked)) return linked;
  const method: LoginMethodId = isProvider(via) ? via : 'google';
  if (error) {
    const code = toErrorCode(error);
    const s = coreStringsFor(ctx.locale);
    const name = methodName(ctx.config, method, s);
    const message = Object.hasOwn(s.redirectErrors, code) ? s.redirectErrors[code as keyof CoreStrings['redirectErrors']](name) : s.redirectFailed(name, error);
    ctx.signInFailed({ code, message });
    return undefined;
  }
  if (isSecondFactor(next)) ctx.signInContinues({ step: FACTOR_STEPS[next], method, factors: named.length ? named : [next] });
  else if (next === 'second-factor-setup') ctx.signInContinues(named.length ? { step: 'setup', method, factors: named } : { step: 'setup', method });
  else if (next === 'authenticator-setup') ctx.signInContinues({ step: 'setup', method, factors: ['authenticator'] });
  else if (next === 'passkey-setup') ctx.signInContinues({ step: 'setup', method, factors: ['passkey'] });
  // A provider that doesn't vouch for the address: its confirmation e-mail went out, the code finishes the sign-up.
  else if (next === 'email-confirmation') ctx.signInContinues({ step: 'email', method, email: email ?? '' });
  // A provider that told no address: the user types one, its confirmation e-mail proves it.
  else if (next === 'email-address') ctx.signInContinues({ step: 'email-address', method });
  return undefined;
}

/**
 * The providers for the sign-in providers the server offers that the app didn't pass: GitHub's redirect,
 * Microsoft's, Apple's, Facebook's, X's, the OpenID Connect providers', and Google's when the server has its code flow (a client secret). Google's One
 * Tap the app passes itself (`new GoogleFedcm()`), since it loads Google's script and prompts on page load.
 */
function automaticProviders(config: ServerConfig, passed: Map<LoginMethodId, SignInProvider>): SignInProvider[] {
  return (config.providers ?? []).flatMap((offered): SignInProvider[] => {
    if (passed.has(offered.id)) return [];
    if (offered.kind === 'oidc') return [new OpenIdConnect(offered.id)];
    if (offered.kind === 'facebook' || offered.kind === 'x') return [new OpenIdConnect(offered.id, offered.kind)];
    if (offered.kind === 'microsoft') return [new Microsoft()];
    if (offered.kind === 'apple') return [new Apple()];
    if (offered.kind === 'github') return [new GitHub()];
    return offered.kind === 'google' && config.google?.codeFlow ? [new GoogleRedirect()] : [];
  });
}

async function initialize(target: State, run: number): Promise<{ ready: Result; result: InitializeResult }> {
  const { serverUrl, providers } = target;
  const call = <T>(path: string, init?: RequestInit): Promise<HttpResult<T>> => request<T>(serverUrl, path, init);

  const failed = (error: { isSuccess: false; error: MadauthError }, leftOut: LoginMethodId[] = []) => ({
    ready: error,
    result: { ...error, leftOut },
  });

  const [config, session] = await Promise.all([
    call<ServerConfig>('/auth/config'),
    call<{ user: MadauthUser }>('/auth/session'),
  ]);
  if (!config.ok) return failed({ isSuccess: false, error: config.error });
  if (!session.ok && session.status !== 401) return failed({ isSuccess: false, error: session.error });
  // A later initialize replaced this one: leave the user and the providers to it.
  if (run !== generation) return failed(fail('cancelled', 'Replaced by a later Madauth.initialize call.'));
  target.config = config.data;
  setUser(session.ok ? session.data.user : null, true);

  let signInError: MadauthError | undefined;
  const ctx: ProviderContext = {
    serverUrl,
    config: config.data,
    get currentUser() {
      return user;
    },
    get signInPending() {
      return pendingStep !== undefined;
    },
    get locale() {
      return currentLocale();
    },
    onLocaleChanged,
    request: call,
    signedIn: (signedIn) => {
      pendingError = undefined;
      pendingStep = undefined;
      setUser(signedIn);
    },
    signInFailed: (error) => {
      const next = nextStepOf(error);
      if (next) {
        continueSignIn(next);
        return;
      }
      signInError ??= error;
      pendingError = error;
      console.error('[madauth]', error.code, error.message);
      // The user left the dialog or the page to sign in (a redirect, a link, One Tap): the dialog shows why
      // it failed. Not over a session, e.g. a confirmation link clicked again after it signed the user in.
      if (!user) openDialogSoon();
    },
    signInContinues: continueSignIn,
  };
  // Every sign-in provider the server offers gets its button, also when the app didn't pass it.
  for (const provider of automaticProviders(config.data, providers)) providers.set(provider.method, provider);
  await handleVerifyLink(ctx);
  await handleSignInLink(ctx, providers);
  const emailChange = await handleChangeLink(ctx);
  const linked = handleRedirectReturn(ctx);
  // A provider for a method the server doesn't offer (e.g. GoogleRedirect without a Google client on
  // the server) is left out, so the page works with the other methods: the server's configuration
  // decides what is on, and a development server often has less than production. Other failures
  // (e.g. Google's script not loading) fail initialize.
  const notEnabled: string[] = [];
  const leftOut: LoginMethodId[] = [];
  for (const provider of providers.values()) {
    const result = await provider.setup(ctx);
    if (result.isSuccess) continue;
    if (result.error.code !== 'flow_not_enabled') return failed(result);
    providers.delete(provider.method);
    leftOut.push(provider.method);
    notEnabled.push(result.error.message);
    console.warn('[madauth]', result.error.code, `${result.error.message} Sign-in with "${provider.method}" is left out.`);
  }
  if (providers.size === 0 && notEnabled.length > 0) {
    return failed(fail('flow_not_enabled', `No sign-in method is enabled on the madAuth server. ${notEnabled.join(' ')}`), leftOut);
  }
  // Opened from a password reset link: show the dialog's "new password" form once madAuth is ready.
  if (Madauth.password.pendingReset) openDialogSoon();
  // Opened from the link that confirms a new address: the dialog says how it went, on the user's methods if they are signed in here.
  // With `ui: 'custom'` the app shows it from `emailChanged` itself, so nothing is kept for a dialog.
  if (emailChange && target.ui === 'dialog') {
    pendingEmailChange = emailChange;
    openDialogSoon(user ? 'methods' : 'signin');
  }
  // A failed redirect sign-in (or address change) is reported by initialize, but madAuth itself is ready.
  const error = signInError ?? (emailChange && !emailChange.isSuccess ? emailChange.error : undefined);
  const extra = { ...(linked ? { linked } : {}), ...(emailChange?.isSuccess ? { emailChanged: emailChange.email } : {}) };
  return { ready: ok(), result: error ? { isSuccess: false, error, leftOut, ...extra } : { isSuccess: true, leftOut, ...extra } };
}

async function whenReady(): Promise<Result> {
  if (!state) return fail('not_initialized', 'Call Madauth.initialize({ providers: [...] }) first.');
  return state.ready;
}

const core: Core = {
  isConfigured: () => !!state,
  whenReady,
  provider: (method) => state?.providers.get(method),
  config: () => state?.config,
  locale: currentLocale,
  request: (path, init) => request(state!.serverUrl, path, init),
  serverUrl: () => state?.serverUrl,
  signedIn: (signedIn) => {
    pendingError = undefined;
    pendingStep = undefined;
    setUser(signedIn);
  },
  currentUser: () => user,
  pendingStep: () => pendingStep ?? null,
  setPendingStep: stepPending,
};

/** The page's `<madauth-login>`, created when it has none. */
function dialogElement() {
  let dialog = document.querySelector('madauth-login');
  if (!dialog) {
    dialog = document.createElement('madauth-login');
    document.body.append(dialog);
  }
  return dialog;
}

/**
 * Fails unless madAuth is ready and shows its own dialog: not with `@madauth/web/client`, which leaves the dialog
 * out, and not with `ui: 'custom'`; `instead` names the calls for a screen of the app's own.
 */
async function dialogReady(call: string, instead = ''): Promise<Result> {
  const ready = await whenReady();
  if (!ready.isSuccess) return ready;
  if (!customElements.get('madauth-login')) {
    return fail('invalid_options', `Madauth.${call}() opens madAuth's dialog, which '@madauth/web/client' leaves out: import from '@madauth/web' instead.${instead && ` Or use ${instead}.`}`);
  }
  if (state!.ui === 'custom') {
    return fail('invalid_options', `Madauth.${call}() opens madAuth's dialog, but initialize was called with ui: 'custom'.${instead && ` Use ${instead} instead.`}`);
  }
  return ok();
}

/** The dialog's events that end a flow, each with the result it resolves to. */
type FlowEvents<T> = { [K in keyof HTMLElementEventMap]?: (event: HTMLElementEventMap[K]) => T };

/**
 * Opens the dialog with `open` and resolves with the result of the first of `events` it fires, or with
 * `closed` when it is closed (`madauth-cancel`).
 */
function dialogFlow<T>(open: (element: HTMLElementTagNameMap['madauth-login']) => Promise<void>, events: FlowEvents<T>, closed: T): Promise<T> {
  const element = dialogElement();
  return new Promise((resolve) => {
    const all: [string, (event: never) => T][] = [...Object.entries(events), ['madauth-cancel', () => closed]];
    const listeners = all.map(([name, toResult]) => [name, (event: Event) => finish(toResult(event as never))] as const);
    const finish = (result: T) => {
      for (const [name, listener] of listeners) element.removeEventListener(name, listener);
      resolve(result);
    };
    for (const [name, listener] of listeners) element.addEventListener(name, listener);
    void open(element);
  });
}

/**
 * The madAuth client. Call {@link Madauth.initialize} once (no need to await it); every other method
 * waits for it. Methods resolve to a {@link Result} and never throw for expected failures.
 */
export const Madauth = {
  /**
   * Configures madAuth: checks the server, sets up the providers (e.g. shows Google One Tap) and loads
   * the current session. Failures are returned and also logged to the console. A provider whose method
   * the server doesn't offer (e.g. `GoogleRedirect` without a client secret on the server) is left out
   * with a warning and named in the result's `leftOut`; the other methods work. Calling it again replaces
   * the configuration.
   */
  initialize(options: MadauthOptions): Promise<InitializeResult> {
    const run = ++generation;
    pendingError = undefined;
    pendingStep = undefined;
    const valid = validate(options);
    changeLocale(valid.isSuccess ? valid.locale : undefined);
    if (!valid.isSuccess) {
      state = { serverUrl: '', providers: new Map(), ui: 'dialog', emailTexts: 'link-and-code', ready: Promise.resolve(valid) };
      logError(valid);
      return Promise.resolve({ ...valid, leftOut: [] });
    }
    const next: State = { serverUrl: valid.serverUrl, providers: valid.providers, ui: valid.ui, emailTexts: valid.emailTexts, ready: Promise.resolve(ok()) };
    state = next;
    followOtherTabs();
    const done = initialize(next, run);
    next.ready = done.then((d) => d.ready);
    return done.then((d) => {
      logError(d.result);
      return d.result;
    });
  },

  /**
   * Opens the sign-in dialog (creating a `<madauth-login>` if the page has none) and resolves with the
   * signed-in user, or fails with `cancelled` when the dialog is closed. With `GoogleRedirect` the page
   * navigates to Google; the user then arrives through {@link Madauth.onAuthStateChanged}.
   * `email` fills the e-mail field, so the user only has to type the password; `view: 'signup'` opens it on
   * the "Create account" form.
   */
  async showSignInDialog(options: SignInOptions = {}): Promise<Result<{ user: MadauthUser }>> {
    if (options.view !== undefined && options.view !== 'signin' && options.view !== 'signup') {
      return fail('invalid_options', `view must be 'signin' or 'signup' but is "${String(options.view)}".`);
    }
    const ready = await dialogReady('showSignInDialog');
    if (!ready.isSuccess) return ready;
    return dialogFlow<Result<{ user: MadauthUser }>>(
      (element) => element.open(options),
      { 'madauth-signed-in': (e) => ({ isSuccess: true, user: e.detail.user }) },
      fail('cancelled', 'The sign-in dialog was closed.'),
    );
  },

  /**
   * Opens the dialog on the "Set up authenticator app" screen for the signed-in user: a QR code to scan
   * with the app, a field for the first code it shows, and the recovery codes to save. Resolves with the
   * recovery codes once the user has seen them. A user who has an app already is asked for a code from it
   * first: a new app replaces it. Fails with `cancelled` when the dialog is closed before, `no_session` when
   * nobody is signed in, and `flow_not_enabled` when the server has the app switched off (no `new Authenticator()`
   * is needed). With `ui: 'custom'` use `Madauth.authenticator.startSetup()` and `confirmSetup()`.
   */
  async showSetUpAuthenticatorDialog(): Promise<Result<{ recoveryCodes: string[] }>> {
    const ready = await dialogReady('showSetUpAuthenticatorDialog', 'Madauth.authenticator.startSetup() and confirmSetup()');
    if (!ready.isSuccess) return ready;
    if (!state!.config?.authenticator) {
      return fail('flow_not_enabled', 'The madAuth server has the authenticator app switched off: no sign-in method is set to ask for it, and it does not sign in on its own.');
    }
    if (!user) return fail('no_session', 'Nobody is signed in.');
    return dialogFlow<Result<{ recoveryCodes: string[] }>>(
      (element) => element.openAuthenticatorSetup(),
      {
        'madauth-authenticator-enabled': (e) => ({ isSuccess: true, recoveryCodes: e.detail.recoveryCodes }),
        // The setup can't go on (e.g. the session ended meanwhile): the dialog shows why, and the caller learns it too.
        'madauth-authenticator-failed': (e) => ({ isSuccess: false, error: e.detail.error }),
      },
      fail('cancelled', 'The dialog was closed.'),
    );
  },

  /**
   * Opens the dialog on the "Add your phone number" screen for the signed-in user: a field for the number,
   * then one for the code sent to it. Resolves with the number as it is shown (masked) once it is confirmed.
   * A user who has a number already is asked for a code sent to it first: the new number replaces it. Fails
   * with `cancelled` when the dialog is closed before, `no_session` when nobody is signed in, and
   * `flow_not_enabled` when the server has SMS codes switched off. With `ui: 'custom'` use
   * `Madauth.sms.setUp()` and `confirmSetup()`.
   */
  async showSetUpSmsDialog(): Promise<Result<{ phone: string }>> {
    const ready = await dialogReady('showSetUpSmsDialog', 'Madauth.sms.setUp() and confirmSetup()');
    if (!ready.isSuccess) return ready;
    if (!state!.config?.sms) return fail('flow_not_enabled', 'The madAuth server has SMS codes switched off.');
    if (!user) return fail('no_session', 'Nobody is signed in.');
    return dialogFlow<Result<{ phone: string }>>(
      (element) => element.openSmsSetup(),
      {
        'madauth-sms-enabled': (e) => ({ isSuccess: true, phone: e.detail.phone }),
        'madauth-sms-failed': (e) => ({ isSuccess: false, error: e.detail.error }),
      },
      fail('cancelled', 'The dialog was closed.'),
    );
  },

  /**
   * Opens the dialog on the "Create a passkey" screen for the signed-in user; the browser's passkey dialog
   * follows. Resolves with the new passkey. Within two minutes of signing in only: later the dialog asks the
   * user to sign in again first, and goes on with the passkey after. Fails with `cancelled` when the dialog
   * is closed before, `no_session` when nobody is signed in, and `flow_not_enabled` when the server has
   * passkeys switched off or the browser has none. With `ui: 'custom'` use `Madauth.passkey.add()`.
   */
  async showSetUpPasskeyDialog(): Promise<Result<{ passkey: PasskeyInfo }>> {
    const ready = await dialogReady('showSetUpPasskeyDialog', 'Madauth.passkey.add()');
    if (!ready.isSuccess) return ready;
    if (!Madauth.passkey.available) return fail('flow_not_enabled', 'The madAuth server has passkeys switched off, or this browser has none.');
    if (!user) return fail('no_session', 'Nobody is signed in.');
    return dialogFlow<Result<{ passkey: PasskeyInfo }>>(
      (element) => element.openPasskeySetup(),
      { 'madauth-passkey-added': (e) => ({ isSuccess: true, passkey: e.detail.passkey }) },
      fail('cancelled', 'The dialog was closed.'),
    );
  },

  /**
   * Opens the dialog on the signed-in user's sign-in methods, second factors, recovery codes and sessions: a row
   * for each one the server offers, whether the user has it or not, with buttons to add, change or remove it.
   * Resolves when the dialog is closed. Changing a method takes a sign-in within the last
   * two minutes: the dialog asks the user to sign in again when needed. Fails with `no_session` when nobody is
   * signed in. With `ui: 'custom'` use `Madauth.methods` and the methods' own calls.
   */
  async showManageSignInMethodsDialog(): Promise<Result> {
    const ready = await dialogReady('showManageSignInMethodsDialog', 'Madauth.methods');
    if (!ready.isSuccess) return ready;
    if (!user) return fail('no_session', 'Nobody is signed in.');
    return dialogFlow<Result>((element) => element.openMethods(), {}, ok());
  },

  /**
   * Opens the dialog on the signed-in user's API keys: which they have, each with a button to revoke it, and
   * a form to make one (its name, its scopes, when it expires) that shows the new key once, to copy. Resolves
   * when the dialog is closed. Making a key takes a sign-in within the last two minutes: the dialog asks the
   * user to sign in again when needed. Fails with `no_session` when nobody is signed in. With `ui: 'custom'`
   * use `Madauth.apiKeys`.
   */
  /**
   * Opens the dialog to sign in a device without a browser (a TV, a command-line tool) that shows a code: the
   * user types it, or `code` comes from the page's URL (`madauth_device`, see "OpenID Connect provider" in
   * docs/server.md), sees which application asks, and approves or denies it. A user who isn't signed in signs
   * in first. Resolves with `approved` once the user decided; fails with `cancelled` when the dialog is closed
   * before. With `ui: 'custom'` use `Madauth.device`.
   */
  async showDeviceApprovalDialog(options: { code?: string } = {}): Promise<Result<{ approved: boolean }>> {
    const ready = await dialogReady('showDeviceApprovalDialog', 'Madauth.device');
    if (!ready.isSuccess) return ready;
    if (options.code !== undefined && typeof options.code !== 'string') return fail('invalid_options', 'code must be a string.');
    return dialogFlow<Result<{ approved: boolean }>>(
      (element) => element.openDevice(options.code),
      { 'madauth-device-decided': (event) => ok({ approved: event.detail.approved }) },
      fail('cancelled', 'The dialog was closed.'),
    );
  },

  /**
   * Opens the dialog on a chat app's request for access (Claude, ChatGPT; see "Chat apps and other third-party
   * clients" in docs/server.md), for the app's consent page: `id` is `madauth_consent` from the page's URL. It shows
   * the chat app's name with its host and what each scope allows, with Allow and Cancel; a user who isn't signed in,
   * or whose sign-in is too old to allow, signs in first. The answer sends the browser on with `location.assign`:
   * to the authorization, which gives the chat app its code, or back to the chat app with `access_denied`. Resolves
   * with `approved` just before; fails with `cancelled` when the dialog is closed before (the request then waits
   * until it expires, ten minutes after it came). With `ui: 'custom'` use `Madauth.consent`.
   */
  async showConsentDialog(options: { id: string }): Promise<Result<{ approved: boolean }>> {
    const ready = await dialogReady('showConsentDialog', 'Madauth.consent');
    if (!ready.isSuccess) return ready;
    if (typeof options?.id !== 'string' || !options.id) return fail('invalid_options', 'id must be the request’s id, madauth_consent from the page’s URL.');
    return dialogFlow<Result<{ approved: boolean }>>(
      (element) => element.openConsent(options.id),
      { 'madauth-consent-decided': (event) => ok({ approved: event.detail.approved }) },
      fail('cancelled', 'The dialog was closed.'),
    );
  },

  async showManageApiKeysDialog(): Promise<Result> {
    const ready = await dialogReady('showManageApiKeysDialog', 'Madauth.apiKeys');
    if (!ready.isSuccess) return ready;
    if (!user) return fail('no_session', 'Nobody is signed in.');
    return dialogFlow<Result>((element) => element.openApiKeys(), {}, ok());
  },

  /**
   * Opens the dialog on the server's sign-in providers, for admins: the list with each one's state, forms to add
   * one (Google, GitHub or an OpenID Connect provider, with the callback URL to register at it), to change it and
   * to switch it on with its policy for a second factor, and its removal, confirmed with how many users sign in
   * with it alone. Resolves when the dialog is closed. Changes take a sign-in within the last two minutes: the
   * dialog asks the admin to sign in again when needed. Fails without opening the dialog with `no_session` when
   * nobody is signed in and `forbidden` for a user without the role `admin`, so the page can leave its button
   * out. With `ui: 'custom'` use `Madauth.admin`.
   */
  async showAdminDialog(): Promise<Result> {
    const ready = await dialogReady('showAdminDialog', 'Madauth.admin');
    if (!ready.isSuccess) return ready;
    if (!user) return fail('no_session', 'Nobody is signed in.');
    // Read first: a user who may not see the providers gets the error, and no dialog.
    const listed = await Madauth.admin.listProviders();
    if (!listed.isSuccess) return listed;
    return dialogFlow<Result>((element) => element.openAdmin(listed), {}, ok());
  },

  /**
   * Changes the language of the dialog and of the e-mails, e.g. when the user switches the language of
   * your app. An open dialog shows the new language at once. See {@link MadauthOptions.locale}.
   */
  setLocale(locale: string): void {
    if (typeof locale !== 'string') {
      console.error('[madauth]', 'invalid_options', `locale must be a language tag such as 'de' or 'de-CH' but is "${String(locale)}".`);
      return;
    }
    changeLocale(locale);
  },

  /** Ends the session on the server and notifies {@link Madauth.onAuthStateChanged} listeners. */
  async signOut(): Promise<Result> {
    const ready = await whenReady();
    if (!ready.isSuccess) return ready;
    const res = await request(state!.serverUrl, '/auth/logout', { method: 'POST' });
    if (!res.ok) return { isSuccess: false, error: res.error };
    for (const provider of state!.providers.values()) provider.onSignedOut?.();
    pendingStep = undefined;
    setUser(null);
    return ok();
  },

  /**
   * Deletes the signed-in user's account on the madAuth server and signs them out: the user with all their
   * sign-in methods, whichever way they signed in. Delete the user's data in your own backend first, while
   * they are still signed in. Once the user has an authenticator app, a current code from it (or a recovery
   * code) is needed: without one it fails with `code_required`, with a wrong one with `code_invalid`.
   * Fails with `no_session` when nobody is signed in, `reauth_required` more than two minutes after signing in,
   * and `own_admin_role` for a user with the role `admin`: another admin takes it from them first. With `GoogleFedcm`, the app's access to the user's
   * Google account is revoked as well, so Google no longer lists it among their connected apps.
   */
  async deleteAccount(options?: DeleteAccountOptions): Promise<Result> {
    const ready = await whenReady();
    if (!ready.isSuccess) return ready;
    const res = await request<DeletedAccount | undefined>(state!.serverUrl, '/auth/account/delete', { method: 'POST', body: options ? { ...options } : undefined });
    if (!res.ok && !(res.status === 401 && res.error.code === 'no_session')) return { isSuccess: false, error: res.error };
    for (const provider of state!.providers.values()) {
      provider.onSignedOut?.();
      // A 204 has no body: the user had no Google account.
      if (res.ok) provider.onAccountDeleted?.(res.data ?? {});
    }
    setUser(null);
    return res.ok ? ok() : fail('no_session', 'Nobody is signed in.');
  },

  /** Asks the server for the current session. Fails with `no_session` when nobody is signed in. */
  async getSession(): Promise<Result<{ user: MadauthUser }>> {
    const ready = await whenReady();
    if (!ready.isSuccess) return ready;
    const res = await request<{ user: MadauthUser }>(state!.serverUrl, '/auth/session');
    if (res.ok) {
      setUser(res.data.user);
      return { isSuccess: true, user: res.data.user };
    }
    if (res.status === 401) {
      setUser(null);
      return fail('no_session', 'Nobody is signed in.');
    }
    return { isSuccess: false, error: res.error };
  },

  /**
   * Resolves when the session cookie can be relied on for a request to your own backend, and to whether
   * somebody is signed in. It resolves at once while the session is valid and when nobody is signed in;
   * a session that has expired (e.g. the page was opened after hours) is renewed first. Also false when an
   * impersonation turned out to be over: `currentUser` is another one then, so don't send what the page holds.
   *
   * ```ts
   * await Madauth.sessionReady();
   * const response = await fetch('/api/orders'); // the backend finds a valid session cookie
   * ```
   */
  async sessionReady(): Promise<boolean> {
    if (!state?.serverUrl) return false;
    const expiry = sessionExpiry();
    if (expiry !== undefined) return expiry - Date.now() > RENEW_BEFORE_MS ? true : renew();
    // No cookie from the server. On the server's own origin that means nobody is signed in. A server on
    // another origin may have set a cookie this page can't see, so it is asked.
    if (new URL(state.serverUrl).origin === location.origin) return user !== null;
    await whenReady();
    return user !== null;
  },

  /** The last known signed-in user, or null. */
  get currentUser(): MadauthUser | null {
    return user;
  },

  /** E-mail & password sign-in for custom login screens. Needs `new Password()`. */
  password: createPasswordApi(core),

  /**
   * Google sign-in for custom login screens: its button (needs `new GoogleFedcm()` or `new GoogleRedirect()`),
   * or an ID token the app obtained itself (`nonce` and `signIn`, which need neither).
   */
  google: createGoogleApi(core),

  /** GitHub sign-in for custom login screens. Needs `new GitHub()`. */
  github: createGitHubApi(core),

  /**
   * Sign in with Apple for custom login screens: its button, or an identity token the app obtained itself with
   * Apple's own sheet in a native app (`nonce` and `signIn`). The server offers it once an admin added Apple.
   */
  apple: createAppleApi(core),

  /**
   * A sign-in provider the server offers, by its id, for custom login screens: its button, or its redirect
   * without one. For the OpenID Connect providers an admin added (e.g. `Madauth.provider('gitlab')`), and for
   * Google and GitHub too.
   */
  provider(id: string): ProviderApi {
    return createProviderApi(core, id);
  },

  /** Enterprise connections for custom login screens: the company sign-in of an address, found by its domain. */
  sso: createSsoApi(core),

  /** The authenticator app for custom login screens: sign-in, the second step, the setup. Needs `new Authenticator()`. */
  authenticator: createAuthenticatorApi(core),

  /** The passwordless e-mail link for custom login screens. Needs `new EmailLink()`. */
  emailLink: createEmailLinkApi(core),

  /** SMS codes as a second factor: the second step, and adding or removing the phone. Needs no provider. */
  sms: createSmsApi(core),

  /** Passkeys: signing in with one (needs `new Passkey()`), the second step, adding and renaming them. */
  passkey: createPasskeyApi(core),

  /** The signed-in user's sign-in methods: listing and removing them. */
  methods: createMethodsApi(core),

  /** The signed-in user's e-mail address: changing it, confirmed by a link or code sent to the new one. */
  email: createEmailApi(core),

  /** The signed-in user's second factors: which one a sign-in asks for first. */
  secondFactor: createSecondFactorApi(core),

  /** The signed-in user's API keys, for programs that call your app's API or madAuth's admin API: making, listing and revoking them. */
  apiKeys: createApiKeysApi(core),

  /** The signed-in user's sessions: where they are signed in, and ending one or all others. */
  sessions: createSessionsApi(core),

  /** Acting as another user, for users with the role `impersonate`; `<madauth-impersonation-banner>` shows it. */
  impersonation: createImpersonationApi(core, { signedOut: () => setUser(null), changed: () => tabs?.postMessage(null) }),

  /** Reading and setting claims and settings, for users with the role `admin`. */
  admin: createAdminApi(core),
  /** Approving a device's sign-in (a TV, a command-line tool) on a custom screen; the dialog does it with `showDeviceApprovalDialog`. */
  device: createDeviceApi(core),
  /** The app's consent page for chat apps (Claude, ChatGPT) on a custom screen: what one asks for, and the user's answer; the dialog does it with `showConsentDialog`. */
  consent: createConsentApi(core),
  /** The chat apps the signed-in user connected, and disconnecting one. */
  connections: createConnectionsApi(core),
  /** Tokens instead of cookies for a native app that signs in with a Google ID token or an Apple identity token it obtained itself. */
  tokens: createTokensApi(core),

  /**
   * Calls `listener` with the current user once it is known, and again on every sign-in and sign-out.
   * Returns a function that unsubscribes. Can be called before `initialize`.
   */
  onAuthStateChanged(listener: AuthStateListener): () => void {
    listeners.add(listener);
    if (userKnown) {
      queueMicrotask(() => {
        if (listeners.has(listener)) listener(user);
      });
    }
    return () => {
      listeners.delete(listener);
    };
  },
};

// --- Internal, for <madauth-login> ---

/** The provider registered for a sign-in method, if any. */
export function providerFor(method: LoginMethodId): SignInProvider | undefined {
  return state?.providers.get(method);
}

/** The OpenID Connect providers' methods that are registered, in the order the server lists them. */
export function providerMethods(): string[] {
  return [...(state?.providers.keys() ?? [])].filter((method) => !isBuiltInMethodId(method));
}

/** How the texts name a method: a provider by the name an admin gave it. */
export function nameOfMethod(method: LoginMethodId, s: CoreStrings): string {
  return methodName(state?.config, method, s);
}

/** Whether a method is a registered sign-in provider's: Google, GitHub or an OpenID Connect provider. */
export function isProviderMethod(method: LoginMethodId): boolean {
  return method === 'google' || method === 'github' || providerMethods().includes(method);
}

/** Resolves when madAuth is usable (or why not). */
export function readyForDialog(): Promise<Result> {
  return whenReady();
}

/** The locale of the dialog's texts and of the e-mails: the configured one, else the page's, else the browser's. */
export function currentLocale(): string | undefined {
  return configuredLocale || document.documentElement.lang || navigator.language || undefined;
}

/** How the dialog describes the e-mails that confirm an address or sign in (`MadauthOptions.emailTexts`). */
export function currentEmailTexts(): EmailTexts {
  return state?.emailTexts ?? 'link-and-code';
}

/** Calls `listener` when the configured locale changes. Returns a function that unsubscribes. */
export function onLocaleChanged(listener: () => void): () => void {
  localeListeners.add(listener);
  // Without a configured locale the page's <html lang> counts, so a page that changes it is followed too.
  if (!langObserver && typeof MutationObserver !== 'undefined') {
    langObserver = new MutationObserver(() => {
      if (!configuredLocale) for (const l of [...localeListeners]) l();
    });
    langObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  }
  return () => {
    localeListeners.delete(listener);
  };
}

/** Returns and clears an error from a sign-in that happened outside the dialog. */
export function takePendingError(): MadauthError | undefined {
  const error = pendingError;
  pendingError = undefined;
  return error;
}

/** Returns and clears the outcome of the link that confirmed a new address, if the page was opened from one. */
export function takePendingEmailChange(): Result<{ email: string }> | undefined {
  const change = pendingEmailChange;
  pendingEmailChange = undefined;
  return change;
}

/** The step a sign-in that started outside the dialog goes on with, if any; the dialog takes it over. */
export function takePendingStep(): PendingStep | undefined {
  const pending = pendingStep;
  pendingStep = undefined;
  return pending;
}

/** Test hook: forgets all configuration, the user and the listeners. */
export function resetMadauthForTests(): void {
  state = undefined;
  generation++;
  renewing = undefined;
  clearTimeout(impersonationTimer);
  tabs?.close();
  tabs = undefined;
  user = null;
  userKnown = false;
  pendingError = undefined;
  pendingStep = undefined;
  pendingEmailChange = undefined;
  dialogQueued = false;
  queuedView = 'signin';
  configuredLocale = undefined;
  listeners.clear();
  localeListeners.clear();
  langObserver?.disconnect();
  langObserver = undefined;
}

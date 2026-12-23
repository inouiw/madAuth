import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from 'lit';
import { live } from 'lit/directives/live.js';
import {
  Madauth,
  currentEmailTexts,
  currentLocale,
  isProviderMethod,
  nameOfMethod,
  onLocaleChanged,
  providerFor,
  providerMethods,
  readyForDialog,
  takePendingEmailChange,
  takePendingError,
  takePendingStep,
  type SignInOptions,
} from './madauth.js';
import { isBuiltInMethodId, loginMethods, type LoginMethod, type LoginMethodId } from './methods.js';
import type { SignInMethodInfo } from './scopes/methods.js';
import type { NewProvider, OidcPreset, ProviderChanges, ProviderInfo, ProviderKind, Settings } from './scopes/admin.js';
import type { ApiKeyInfo, ApiKeyScope } from './scopes/api-keys.js';
import type { SessionInfo } from './scopes/sessions.js';
import type { ConsentRequest } from './scopes/connections.js';
import type { DeviceRequest } from './scopes/device.js';
import type { PasskeyInfo } from './scopes/passkey.js';
import { pendingStepOf, secondStepOf, type PendingStep, type SecondFactorPolicy } from './providers/provider.js';
import type { CodeOptions } from './scopes/authenticator.js';
import { qrModules, qrViewBox, type QrModules } from './qr.js';
import { SECOND_FACTORS, type MadauthError, type MadauthErrorCode, type MadauthUser, type Result, type SecondFactor } from './result.js';
import { languageOf } from './strings-core.js';
import { stringsFor, type Strings } from './strings.js';

export interface SignedInDetail {
  method: LoginMethodId;
  user: MadauthUser;
}

export type ErrorDetail = { method?: LoginMethodId } & MadauthError;

/** The authenticator app was set up and the recovery codes shown. */
export interface AuthenticatorEnabledDetail {
  recoveryCodes: string[];
}

/** `madauth-authenticator-failed`: the setup opened by `Madauth.showSetUpAuthenticatorDialog()` can't go on. */
export interface AuthenticatorFailedDetail {
  error: MadauthError;
}

/** `madauth-sms-enabled`: the signed-in user added (or replaced) their phone number for SMS codes. `phone` is masked. */
export interface SmsEnabledDetail {
  phone: string;
}

/** `madauth-device-decided`: the user approved or denied a device's sign-in in the dialog of `Madauth.showDeviceApprovalDialog()`. */
export interface DeviceDecidedDetail {
  approved: boolean;
  /** The application on the device. */
  client: { id: string; name: string };
}

/** `madauth-consent-decided`: the user allowed or cancelled a chat app's request in the dialog of `Madauth.showConsentDialog()`; the browser goes on to `redirectTo` next. */
export interface ConsentDecidedDetail {
  approved: boolean;
  /** The chat app, as its metadata document names it, and the host of its client ID. */
  client: { id: string; name: string; host: string };
  /** Where the dialog sends the browser: the authorization again, or the chat app with `error=access_denied`. */
  redirectTo: string;
}

/** `madauth-sms-failed`: the setup opened by `Madauth.showSetUpSmsDialog()` can't go on. */
export interface SmsFailedDetail {
  error: MadauthError;
}

/** `madauth-passkey-added`: the signed-in user added a passkey. */
export interface PasskeyAddedDetail {
  passkey: PasskeyInfo;
}

/** What the user does with their app in its view: new recovery codes, a new app in its place, or removing it. */
type AppAction = 'codes' | 'replace' | 'remove';

/** From this many recovery codes left, the app's view says to get new ones. */
const FEW_RECOVERY_CODES = 3;

/** The screens of the dialog. */
type View =
  | 'signin'
  | 'signup'
  | 'check-inbox'
  | 'email-address'
  | 'forgot'
  | 'reset'
  | 'authenticator'
  | 'authenticator-code'
  | 'authenticator-setup'
  | 'authenticator-codes'
  | 'authenticator-manage'
  | 'authenticator-confirm'
  | 'email-link'
  | 'sms-code'
  | 'sms-setup'
  | 'sms-setup-code'
  | 'passkey'
  | 'passkey-setup'
  | 'methods'
  | 'add-password'
  | 'change-password'
  | 'change-email'
  | 'change-email-code'
  | 'api-keys'
  | 'api-key-create'
  | 'api-key-created'
  | 'device-code'
  | 'device-approve'
  | 'device-done'
  | 'consent'
  | 'consent-done'
  | 'admin-providers'
  | 'admin-add'
  | 'admin-provider'
  | 'admin-remove';

/**
 * The views that change the signed-in user's methods, second factors or keys, or the providers: a change needs a
 * recent sign-in, and after signing in again the dialog goes back to them. `sms-code` is one while it approves
 * a new number with a code to the current one.
 */
const changeViews = [
  'passkey-setup',
  'methods',
  'add-password',
  'change-email',
  'authenticator-manage',
  'authenticator-confirm',
  'api-key-create',
  'device-code',
  'device-approve',
  'consent',
  'authenticator-setup',
  'sms-setup',
  'sms-code',
  'admin-provider',
  'admin-remove',
] as const satisfies readonly View[];

/** What the provider form of the admin dialog holds while it is filled in; kept while the admin signs in again. */
interface ProviderDraft {
  /** An OpenID Connect provider's id; Google's and GitHub's is their kind. */
  id: string;
  name: string;
  issuer: string;
  clientId: string;
  /** Empty: none for a new provider, the current one kept for a provider being changed. */
  clientSecret: string;
  removeSecret: boolean;
  scopes: string;
  trustEmail: boolean;
  /** Microsoft: `common`, `organizations`, `consumers`, or `single` with `tenantId`; empty until chosen. */
  tenantChoice: '' | 'common' | 'organizations' | 'consumers' | 'single';
  tenantId: string;
  /** Apple: the Team ID, the Key ID of the key in `clientSecret`, and the App IDs separated by spaces. */
  teamId: string;
  keyId: string;
  bundleIds: string;
  /** On as a sign-in method, with this policy for a second factor. */
  on: boolean;
  secondFactor: SecondFactorPolicy;
}

const EMPTY_DRAFT: ProviderDraft = {
  id: '',
  name: '',
  issuer: '',
  clientId: '',
  clientSecret: '',
  removeSecret: false,
  scopes: '',
  trustEmail: false,
  tenantChoice: '',
  tenantId: '',
  teamId: '',
  keyId: '',
  bundleIds: '',
  on: false,
  secondFactor: 'none',
};

/** The Microsoft tenant the form says: one of the audiences, or the tenant id typed for `single`. */
const tenantOf = (d: ProviderDraft): string => (d.tenantChoice === 'single' ? d.tenantId.trim() : d.tenantChoice);
/** How the form shows a stored tenant. */
const tenantChoiceOf = (tenant: string | undefined): Pick<ProviderDraft, 'tenantChoice' | 'tenantId'> =>
  !tenant ? { tenantChoice: '', tenantId: '' } : tenant === 'common' || tenant === 'organizations' || tenant === 'consumers' ? { tenantChoice: tenant, tenantId: '' } : { tenantChoice: 'single', tenantId: tenant };

/** The provider form: a new provider of `kind` (an OpenID Connect provider maybe of a `preset`), or `provider` being changed, with what is typed. */
interface ProviderForm {
  kind: ProviderKind;
  preset?: OidcPreset;
  provider?: ProviderInfo;
  draft: ProviderDraft;
}

/** What the admin dialog offers to add: a kind, or a preset of the OpenID Connect providers. */
type ProviderChoice = ProviderKind | OidcPreset;
const PRESETS: readonly OidcPreset[] = ['gitlab', 'linkedin', 'slack'];
const isPreset = (choice: ProviderChoice): choice is OidcPreset => (PRESETS as readonly string[]).includes(choice);
/** The issuer a preset's form starts with: only GitLab's can be another (a self-hosted instance). */
const GITLAB_ISSUER = 'https://gitlab.com';

/** The issuers where anyone signs up with an address they don't own: gitlab.com's, LinkedIn's and Slack's. */
const PUBLIC_ISSUERS = [GITLAB_ISSUER, 'https://www.linkedin.com/oauth', 'https://slack.com'];
const comparableIssuer = (issuer: string): string => issuer.trim().replace(/\/+$/, '').toLowerCase();

/**
 * Whether an admin may mark a provider's addresses as verified: not those of gitlab.com, LinkedIn or Slack, with a
 * preset or without (the server refuses it), only a self-hosted GitLab's or another OpenID Connect provider's.
 */
const canTrustEmail = (preset: OidcPreset | undefined, issuer: string | undefined): boolean => {
  if (preset === 'linkedin' || preset === 'slack') return false;
  const effective = comparableIssuer(issuer || (preset === 'gitlab' ? GITLAB_ISSUER : ''));
  return !PUBLIC_ISSUERS.some((known) => comparableIssuer(known) === effective);
};

/** What `addProvider` takes for a new provider of `kind` (of `preset`), from the form. */
function newProviderOf(kind: ProviderKind, d: ProviderDraft, preset?: OidcPreset): NewProvider {
  const name = d.name.trim();
  const shared = { clientId: d.clientId.trim(), ...(d.clientSecret ? { clientSecret: d.clientSecret } : {}) };
  if (kind === 'microsoft') return { kind, clientId: shared.clientId, clientSecret: d.clientSecret, tenant: tenantOf(d), ...(name ? { name } : {}) };
  if (kind === 'apple') {
    const bundleIds = d.bundleIds.trim();
    return { kind, clientId: shared.clientId, clientSecret: d.clientSecret, teamId: d.teamId.trim(), keyId: d.keyId.trim(), ...(bundleIds ? { bundleIds } : {}), ...(name ? { name } : {}) };
  }
  if (kind === 'facebook' || kind === 'x') return { kind, clientId: shared.clientId, clientSecret: d.clientSecret, ...(name ? { name } : {}) };
  if (kind !== 'oidc') return { kind, ...shared, ...(name ? { name } : {}) };
  const scopes = d.scopes.trim();
  if (preset) {
    const id = d.id.trim();
    const issuer = preset === 'gitlab' ? d.issuer.trim() : '';
    return {
      kind,
      preset,
      ...(id ? { id } : {}),
      ...(name ? { name } : {}),
      ...(issuer ? { issuer } : {}),
      clientId: shared.clientId,
      clientSecret: d.clientSecret,
      ...(canTrustEmail(preset, issuer || undefined) ? { trustEmail: d.trustEmail } : {}),
      ...(scopes ? { scopes } : {}),
    };
  }
  return {
    kind,
    id: d.id.trim(),
    name,
    issuer: d.issuer.trim(),
    clientId: shared.clientId,
    clientSecret: d.clientSecret,
    ...(canTrustEmail(undefined, d.issuer) ? { trustEmail: d.trustEmail } : {}),
    ...(scopes ? { scopes } : {}),
  };
}

/** What `updateProvider` takes to make `provider` what the form says: only what differs. */
function changesOf(provider: ProviderInfo, d: ProviderDraft): ProviderChanges {
  const name = d.name.trim();
  const clientId = d.clientId.trim();
  const scopes = d.scopes.trim();
  return {
    ...(name && name !== provider.name ? { name } : {}),
    ...(clientId && clientId !== provider.clientId ? { clientId } : {}),
    ...(d.clientSecret ? { clientSecret: d.clientSecret } : d.removeSecret ? { clientSecret: null } : {}),
    ...(provider.kind === 'oidc' && scopes !== (provider.scopes ?? []).join(' ') ? { scopes } : {}),
    // Only while the form shows the box: without it, the form's false says nothing.
    ...(provider.kind === 'oidc' && canTrustEmail(provider.preset, provider.issuer) && d.trustEmail !== !!provider.trustEmail ? { trustEmail: d.trustEmail } : {}),
    ...(provider.kind === 'microsoft' && tenantOf(d) !== provider.tenant ? { tenant: tenantOf(d) } : {}),
    ...(provider.kind === 'apple' && d.teamId.trim() && d.teamId.trim() !== provider.teamId ? { teamId: d.teamId.trim() } : {}),
    ...(provider.kind === 'apple' && d.keyId.trim() && d.keyId.trim() !== provider.keyId ? { keyId: d.keyId.trim() } : {}),
    ...(provider.kind === 'apple' && d.bundleIds.trim() !== (provider.bundleIds ?? []).join(' ') ? { bundleIds: d.bundleIds.trim() } : {}),
  };
}
type ChangeView = (typeof changeViews)[number];
const isChangeView = (view: View): view is ChangeView => (changeViews as readonly View[]).includes(view);

/** What a new API key's lifetime can be, in days; null: it never expires. */
const API_KEY_LIFETIMES = [null, 30, 90, 365] as const;
const DAY_MS = 24 * 60 * 60 * 1000;

/** How long the passkeys' autofill waits with one ceremony before it starts over: the server's lasts five minutes. */
const CONDITIONAL_RENEW_MS = 4 * 60 * 1000;

/** The step a sign-in goes on with, from the error that says so. */
const nextStep = secondStepOf;

/** The key in groups of four, as authenticator apps show it. */
const groupSecret = (secret: string) => secret.replace(/(.{4})(?=.)/g, '$1 ');

const closeIcon = html`
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M18 6 6 18" />
    <path d="m6 6 12 12" />
  </svg>
`;

/** The eye button in a password field shows one of the two, by its aria-pressed. */
const eyeIcons = html`
  <svg class="icon eye" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0" />
    <circle cx="12" cy="12" r="3" />
  </svg>
  <svg class="icon eye-off" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M10.73 5.08a10.74 10.74 0 0 1 11.2 6.57 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-1.44 2.49" />
    <path d="M14.08 14.16a3 3 0 0 1-4.24-4.24" />
    <path d="M17.48 17.5a10.75 10.75 0 0 1-15.42-5.15 1 1 0 0 1 0-.7 10.75 10.75 0 0 1 4.45-5.14" />
    <path d="m2 2 20 20" />
  </svg>
`;

/** Shows or hides the password of an eye button's field (the button's previous sibling). */
function setPasswordShown(button: Element, shown: boolean): void {
  (button.previousElementSibling as HTMLInputElement).type = shown ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(shown));
}

/** Hides every shown password under `root`. */
function hidePasswords(root: ParentNode): void {
  for (const button of root.querySelectorAll('.reveal[aria-pressed="true"]')) setPasswordShown(button, false);
}

const chevronIcon = html`
  <svg class="icon chevron" viewBox="0 0 24 24" aria-hidden="true">
    <path d="m9 18 6-6-6-6" />
  </svg>
`;

const infoIcon = html`
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
    <circle cx="12" cy="12" r="10" />
    <path d="M12 16v-4" />
    <path d="M12 8h.01" />
  </svg>
`;

/** A passkey's icons: a key and a fingerprint, side by side. */
const passkeyIcons = html`
  <span class="icons">
    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z" />
      <circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
    </svg>
    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4" />
      <path d="M14 13.12c0 2.38 0 6.38-1 8.88" />
      <path d="M17.29 21.02c.12-.6.43-2.3.5-3.02" />
      <path d="M2 12a10 10 0 0 1 18-6" />
      <path d="M2 16h.01" />
      <path d="M21.8 16c.2-2 .131-5.354 0-6" />
      <path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2" />
      <path d="M8.65 22c.21-.66.45-1.32.57-2" />
      <path d="M9 6.8a6 6 0 0 1 9 5.2v2" />
    </svg>
  </span>
`;

/** The icon of an OpenID Connect provider's method in the list of the user's methods: no provider's logo. */
const signInIcon = html`
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
    <path d="m10 17 5-5-5-5" />
    <path d="M15 12H3" />
    <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" />
  </svg>
`;

/** Icons of the methods in the rows: under "Other ways to sign in", and in the list of the user's methods. */
const rowIcons: Partial<Record<LoginMethodId, TemplateResult>> = {
  authenticator: html`
    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path
        d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"
      />
      <path d="m9 12 2 2 4-4" />
    </svg>
  `,
  'email-link': html`
    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
      <rect x="2" y="4" width="20" height="16" rx="2" />
      <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
    </svg>
  `,
  password: html`
    <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
      <rect x="3" y="11" width="18" height="11" rx="2" />
      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
    </svg>
  `,
  passkey: passkeyIcons,
};

/**
 * Modal sign-in dialog listing the login methods that are on: those whose provider was passed to
 * `Madauth.initialize` and not left out because the server doesn't offer them. Usually opened with
 * `Madauth.showSignInDialog()`, which creates it when the page has none; add it to your HTML yourself only to customize it.
 *
 * It is built only on the public `Madauth` API, so a custom login screen can do everything it does.
 *
 * @fires madauth-signed-in - A user signed in. `detail` is a {@link SignedInDetail}.
 * @fires madauth-cancel - The dialog was closed without signing in (or before the authenticator app was set up).
 * @fires madauth-error - A sign-in failed, or madAuth is not initialized. `detail` is an {@link ErrorDetail}.
 * @fires madauth-authenticator-enabled - The signed-in user set up the authenticator app and saw the recovery codes. `detail` is an {@link AuthenticatorEnabledDetail}.
 * @fires madauth-sms-enabled - The signed-in user added a phone number for SMS codes. `detail` is an {@link SmsEnabledDetail}.
 * @fires madauth-passkey-added - The signed-in user added a passkey. `detail` is a {@link PasskeyAddedDetail}.
 *
 * @cssprop --madauth-primary - Fill color of the primary buttons.
 * @cssprop --madauth-radius - Corner radius of the dialog, buttons and fields.
 * @cssprop --madauth-font - Font family.
 *
 * @csspart dialog - The `<dialog>` element.
 * @csspart method - Each sign-in method button.
 * @csspart error - The error message.
 * @csspart form - Each form (sign-in, create account, code, new password, the e-mail link's, the authenticator app's, the SMS code's).
 * @csspart input - Each text field.
 * @csspart link - The text buttons, e.g. "Forgot password?".
 * @csspart qr - The QR code of the authenticator app's key (an inline SVG, dark on a white background).
 * @csspart codes - The list of recovery codes.
 * @csspart api-key - A new API key, shown once to copy.
 * @csspart branding - The line "by madAuth" at the bottom, with the link to madauth.com.
 */
export class MadauthLogin extends LitElement {
  static override properties = {
    heading: { type: String },
    codeAutocomplete: { type: String, attribute: 'code-autocomplete' },
    notice: { state: true },
    error: { state: true },
    usable: { state: true },
    view: { state: true },
    primary: { state: true },
    busy: { state: true },
    email: { state: true },
    newEmail: { state: true },
    setup: { state: true },
    recoveryCodes: { state: true },
    useRecovery: { state: true },
    setupNeedsCode: { state: true },
    smsPhone: { state: true },
    factors: { state: true },
    passwordScore: { state: true },
    methodList: { state: true },
    sessionList: { state: true },
    secondFactors: { state: true },
    preferredFactor: { state: true },
    appStatus: { state: true },
    appAction: { state: true },
    apiKeyList: { state: true },
    apiKeyScopes: { state: true },
    chosenScopes: { state: true },
    newApiKey: { state: true },
    adminProviders: { state: true },
    adminSettings: { state: true },
    providerForm: { state: true },
    removal: { state: true },
    deviceRequest: { state: true },
    deviceDecision: { state: true },
    consentRequest: { state: true },
  };

  /** Title shown at the top of the dialog. Default: "Sign in" in the dialog's language. */
  heading = '';

  /**
   * `autocomplete` of the fields for the code from the authenticator app: `off` (the default) or `one-time-code`.
   * `one-time-code` lets password managers offer a stored code, but the iCloud Passwords extension for Chrome then
   * opens its panel on the field even with nothing stored; see docs/custom-ui.md.
   */
  codeAutocomplete: 'off' | 'one-time-code' = 'off';

  /** Message shown below the heading, e.g. after picking a method that is not available yet. */
  private notice?: (strings: Strings) => string;

  /** The new address the signed-in user asked for, while the code sent to it is awaited. */
  private newEmail = '';

  /** Error shown below the heading. */
  private error: (MadauthError & { method?: LoginMethodId }) | null = null;

  /** Whether madAuth is initialized, so providers can render their sign-in UI. */
  private usable = false;

  private view: View = 'signin';

  /** A request is running; the buttons are disabled meanwhile. */
  private busy = false;

  /** The e-mail address last entered, kept across the views. */
  private email = '';

  /** What the e-mail in the check-inbox view is for: confirming the address, a password reset, or a sign-in link. */
  /** What the inbox view's code is for; `confirm`: the address of a sign-up through a provider that doesn't vouch for it. */
  /** `confirm`: a provider's address, the cookie says whose; `address`: one the user typed for a provider that told none. */
  private inboxPurpose: 'verify' | 'reset' | 'signin' | 'confirm' | 'address' = 'verify';

  /** The reset code entered in the check-inbox view, used with the new password. */
  private resetCode?: string;

  /** The method whose sign-in is under way: for the second step, and for a sign-up with the authenticator app or a passkey. */
  private primary: LoginMethodId = 'password';

  /** The authenticator app's setup in progress: the key to show as QR code and as text. */
  private setup?: { secret: string; qr: QrModules };

  /** Whether the setup is a step of a sign-in (the policy requires the app), as opposed to the signed-in user's choice. */
  private setupForSignIn = false;

  /** The recovery codes to show once the app is set up, and the user when the setup finished a sign-in. */
  private recoveryCodes?: string[];
  private setupUser?: MadauthUser;

  /** A recovery code instead of a code from the app. */
  private useRecovery = false;

  /** How hard the new password being typed is to guess, 0 to 4, for the strength meter; null while there is none. */
  private passwordScore: number | null = null;
  /** The meter rates the password a moment after typing stops, and only the latest rating counts. */
  private rateTimer?: ReturnType<typeof setTimeout>;
  private rateRun = 0;
  /** The setup replaces an app the user has: a code from the current one comes first. */
  private setupNeedsCode = false;

  /** The second factors the sign-in under way can finish with, so the code views offer the switch. */
  private factors?: SecondFactor[];
  /** The phone number (masked) a code was sent to. */
  private smsPhone?: string;
  /** The number typed into the phone setup, for the code to the current number and for "send again". */
  private pendingPhone?: string;
  /** What the code in the sms-code view is for: the second step, or approving a new number. */
  private smsCodePurpose: 'signin' | 'replace' = 'signin';
  /** In the setup step of a sign-in: the second factors the user can set up. */
  private setupFactors?: SecondFactor[];
  /** The signed-in user's methods, in the methods view; undefined while they load. */
  private methodList?: SignInMethodInfo[];
  /** The signed-in user's sessions, under the methods; undefined while they load. */
  private sessionList?: SessionInfo[];
  /** Whether the error shown came from ending a session, whose `reauth_required` says so. */
  private sessionError = false;
  /** The user's second factors in the order a sign-in asks for them, and the one they prefer; with the list. */
  private secondFactors?: SecondFactor[];
  private preferredFactor?: SecondFactor | null;
  /** The signed-in user's API keys, in the API keys view; undefined while they load. */
  private apiKeyList?: ApiKeyInfo[];
  /** The scopes the user may give a new key, in its form; undefined while they load. */
  private apiKeyScopes?: ApiKeyScope[];
  /** How many scopes the form of a new key has ticked: it is made with one at least. */
  private chosenScopes = 0;
  /** A key just made, shown this once. */
  private newApiKey?: string;
  /** The server's sign-in providers, in the admin views; undefined while they load. */
  private adminProviders?: ProviderInfo[];
  /** The start of a new provider's callback URL, `<callbackBase><id>/callback`; undefined from servers of the first 0.7 betas. */
  private callbackBase?: string;
  /** The server's sign-in settings, for each provider's state; undefined while they load. */
  private adminSettings?: Settings['methods'];
  private providerForm?: ProviderForm;
  /** The provider to remove, with how many users sign in with it alone. */
  private removal?: { provider: ProviderInfo; usersWithoutSignIn: number };
  /** The view that changes the user's methods and asked them to sign in again: the dialog goes back to it after. */
  private reauthThen?: ChangeView;
  /** The device's code as typed or given, what it asks for once looked up, and what the user decided. */
  private deviceCode = '';
  private deviceRequest?: DeviceRequest;
  private deviceDecision?: 'approved' | 'denied';
  /** The chat app's request: its id from the page's URL, and what it asks for once looked up. */
  private consentId = '';
  private consentRequest?: ConsentRequest;
  /** The passkey's setup or the app's was started from the methods view: it goes back there after. */
  private fromMethods = false;
  /** The signed-in user's app, in its view: how many recovery codes are left; undefined while loading, null if it couldn't be read. */
  private appStatus?: { recoveryCodesLeft: number } | null;
  /** What the app's view does once the user gives a code: new recovery codes, a new app, or removing it. */
  private appAction?: AppAction;
  /** Passkeys offered in the e-mail field's autofill, while the sign-in view is shown: how to stop it, and when it has stopped. */
  private conditional?: { abort: AbortController; done: Promise<void> };
  /** The autofill's sign-in failed: it isn't started again until the view changes, or every render would ask again. */
  private conditionalFailed = false;

  private stopFollowingLocale?: () => void;

  /** The providers' buttons (Google, GitHub), rendered into the slots of the sign-in view, by slot. */
  private buttons = new Map<HTMLElement, { method: LoginMethodId; remove(): void }>();

  override connectedCallback(): void {
    super.connectedCallback();
    // Madauth.setLocale shows an open dialog in the new language.
    this.stopFollowingLocale = onLocaleChanged(() => this.requestUpdate());
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.stopFollowingLocale?.();
  }

  /**
   * Opens the dialog as a modal. Opens on the "new password" form when the page came from a reset link.
   * `email` fills the e-mail field; `view: 'signup'` opens the "Create account" form, unless a reset link or a
   * pending second step takes precedence or no method makes accounts here.
   */
  async open(options: SignInOptions = {}): Promise<void> {
    const email = typeof options.email === 'string' ? options.email.trim() : '';
    if (email) this.email = email;
    // Asked for the "Create account" form: the one the sign-in view's link opens, if any method makes accounts here.
    // Chosen before the first render, so the sign-in view doesn't flash and its passkey autofill doesn't start.
    const ready = await this.show(() => {
      if (options.view !== 'signup' || this.view !== 'signin' || Madauth.password.pendingReset) return;
      const method = this.signUpMethod;
      if (method) this.startSignUp(method);
    });
    if (ready.isSuccess && Madauth.password.pendingReset) this.view = 'reset';
    // A sign-in that started outside the dialog (the redirect flow, an e-mail link) goes on with the app.
    const pending = ready.isSuccess ? takePendingStep() : undefined;
    if (pending) this.continueWith(pending);
    const error = ready.isSuccess ? takePendingError() : ready.error;
    if (error) this.showError(error);
    if (ready.isSuccess) this.showEmailChange((strings, email) => strings.changeEmail.changedSignIn(email));
    // Reopened with nothing changed there is no re-render, so render the providers' buttons here.
    await this.updateComplete;
    this.syncButtons();
    if (email) this.prefill(email);
  }

  /**
   * Opens the dialog on the "Set up authenticator app" screen for the signed-in user. Usually called
   * through `Madauth.showSetUpAuthenticatorDialog()`, which resolves once the recovery codes were shown.
   */
  async openAuthenticatorSetup(): Promise<void> {
    this.setupForSignIn = false;
    this.view = 'authenticator-setup';
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error, 'authenticator');
      return;
    }
    await this.startSetup();
  }

  /**
   * Waits for madAuth, then shows the dialog: it opens with the methods the server offers already in place
   * instead of filling in while it is open. `beforeRender` may pick the view, knowing what the dialog can offer.
   */
  private async show(beforeRender?: () => void): Promise<Result> {
    const ready = await readyForDialog();
    this.usable = ready.isSuccess;
    if (ready.isSuccess) beforeRender?.();
    // What the views show depends on the providers and the server's settings, which a new initialize may have changed.
    this.requestUpdate();
    await this.updateComplete;
    if (!this.dialog.open) this.dialog.showModal();
    // The dialog was closed during the render above: the passkeys' autofill starts now that it is open.
    if (this.view === 'signin' && this.usable) this.startConditional();
    return ready;
  }

  /** Goes on with the second step where a sign-in left off. */
  private continueWith(pending: PendingStep): void {
    void this.stopConditional();
    this.primary = pending.method;
    this.useRecovery = false;
    this.setupNeedsCode = false;
    if (pending.step === 'email') {
      // The address the e-mail went to, masked: the code is sent without it, the browser's cookie says whose.
      this.email = pending.email ?? '';
      this.inboxPurpose = 'confirm';
      this.view = 'check-inbox';
      return;
    }
    if (pending.step === 'email-address') {
      this.email = '';
      this.view = 'email-address';
      void this.suggestAddress(pending.method);
      return;
    }
    if (pending.step === 'setup') {
      this.factors = undefined;
      this.setupForSignIn = true;
      // A server before madAuth 0.6 names none: the app, or a phone (never for a sign-up with the app).
      const named = pending.factors?.length ? pending.factors : undefined;
      this.setupFactors = (named ?? ['authenticator', ...(this.primary !== 'authenticator' && Madauth.sms.available ? (['sms'] as const) : [])]).filter(
        (factor) => factor !== 'passkey' || Madauth.passkey.available,
      );
      // Only passkeys can be set up, and this browser has none: nothing the dialog can do.
      if (!this.setupFactors.length) {
        this.showError({ code: 'passkey_unsupported', message: 'This browser does not support passkeys.' }, this.primary);
        return;
      }
      this.startFactorSetup(this.setupFactors[0]);
      return;
    }
    this.factors = pending.factors;
    if (pending.step === 'code') {
      this.view = 'authenticator-code';
      return;
    }
    if (pending.step === 'passkey') {
      this.view = 'passkey';
      return;
    }
    void this.startSmsStep();
  }

  /** The setup of a second factor in a sign-in: the app, a phone, or a passkey. */
  private startFactorSetup(factor: SecondFactor): void {
    this.notice = undefined;
    this.error = null;
    if (factor === 'passkey') {
      this.view = 'passkey-setup';
      return;
    }
    if (factor === 'sms') {
      this.view = 'sms-setup';
      return;
    }
    this.view = 'authenticator-setup';
    void this.startSetup();
  }

  /**
   * Opens the dialog on the "Create a passkey" screen for the signed-in user. Usually called through
   * `Madauth.showSetUpPasskeyDialog()`, which resolves once the passkey is added.
   */
  async openPasskeySetup(): Promise<void> {
    this.setupForSignIn = false;
    this.fromMethods = false;
    this.view = 'passkey-setup';
    const ready = await this.show();
    if (!ready.isSuccess) this.showError(ready.error);
  }

  /**
   * Opens the dialog on the signed-in user's sign-in methods. Usually called through
   * `Madauth.showManageSignInMethodsDialog()`, which resolves when the dialog is closed.
   */
  async openMethods(): Promise<void> {
    this.setupForSignIn = false;
    this.view = 'methods';
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error);
      return;
    }
    this.showEmailChange((strings, email) => strings.changeEmail.changed(email));
    await this.loadMethods();
  }

  /** How the link that confirms a new address went, when the page was opened from one: `text` says it worked. */
  private showEmailChange(text: (strings: Strings, email: string) => string): void {
    const change = takePendingEmailChange();
    if (!change) return;
    if (!change.isSuccess) {
      this.showError(change.error);
      return;
    }
    const { email } = change;
    this.notice = (strings) => text(strings, email);
    // Signing in follows: with the new address.
    if (this.view === 'signin' && !this.email) this.email = email;
  }

  /**
   * Opens the dialog on the server's sign-in providers, for admins: `listed` is what `Madauth.showAdminDialog()`
   * read to find out whether the user may see them. Usually called through it, which resolves when the dialog is closed.
   */
  async openAdmin(listed: { providers: ProviderInfo[]; callbackBase?: string }): Promise<void> {
    this.setupForSignIn = false;
    this.view = 'admin-providers';
    this.adminProviders = listed.providers;
    this.callbackBase = listed.callbackBase;
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error);
      return;
    }
    // The providers are listed already: only the settings, for their states.
    const settings = await Madauth.admin.getSettings();
    if (settings.isSuccess) this.adminSettings = settings.methods;
    else this.showError(settings.error);
  }

  /**
   * Opens the dialog to approve a device's sign-in: the code's form, or with `code` straight to what the device
   * asks for. A user who isn't signed in signs in first. Usually called through `Madauth.showDeviceApprovalDialog()`.
   */
  async openDevice(code?: string): Promise<void> {
    this.setupForSignIn = false;
    this.deviceCode = code ?? '';
    this.deviceRequest = undefined;
    this.deviceDecision = undefined;
    if (Madauth.currentUser) this.view = 'device-code';
    else {
      // The sign-in, which comes back here once done.
      this.view = 'signin';
      this.reauthThen = 'device-code';
    }
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error);
      return;
    }
    if (this.view === 'device-code' && this.deviceCode) await this.lookupDevice(this.deviceCode);
  }

  /**
   * Opens the dialog on a chat app's request for access (`madauth_consent` in the page's URL): who asks, what each
   * scope allows, Allow or Cancel, then on to where madAuth answers. A user who isn't signed in signs in first.
   * Usually called through `Madauth.showConsentDialog()`.
   */
  async openConsent(id: string): Promise<void> {
    this.setupForSignIn = false;
    this.consentId = id;
    this.consentRequest = undefined;
    if (Madauth.currentUser) this.view = 'consent';
    else {
      // The sign-in, which comes back here once done.
      this.view = 'signin';
      this.reauthThen = 'consent';
    }
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error);
      return;
    }
    if (this.view === 'consent') await this.lookupConsent();
  }

  /**
   * Opens the dialog on the signed-in user's API keys. Usually called through
   * `Madauth.showManageApiKeysDialog()`, which resolves when the dialog is closed.
   */
  async openApiKeys(): Promise<void> {
    this.setupForSignIn = false;
    this.view = 'api-keys';
    const ready = await this.show();
    if (!ready.isSuccess) {
      this.showError(ready.error);
      return;
    }
    await this.loadApiKeys();
  }

  /**
   * Opens the dialog on the "Add your phone number" screen for the signed-in user. Usually called through
   * `Madauth.showSetUpSmsDialog()`, which resolves once the number is confirmed.
   */
  async openSmsSetup(): Promise<void> {
    this.setupForSignIn = false;
    this.view = 'sms-setup';
    const ready = await this.show();
    if (!ready.isSuccess) this.showError(ready.error);
  }

  /** Shows `email` in the e-mail field, also if the field was edited since, and moves on to the password. */
  private prefill(email: string): void {
    const field = this.renderRoot.querySelector<HTMLInputElement>('input[name="email"]');
    if (field) field.value = email;
    if (this.passwordAvailable) this.renderRoot.querySelector<HTMLInputElement>('form.signin input[name="password"], form.signup input[name="password"]')?.focus();
  }

  /** Closes the dialog without firing `madauth-cancel`. */
  close(): void {
    this.dialog.close('done');
  }

  private get dialog(): HTMLDialogElement {
    return this.renderRoot.querySelector('dialog')!;
  }

  /** The texts in the dialog's language, looked up once per update. */
  private strings: Strings = stringsFor(currentLocale(), currentEmailTexts());

  override willUpdate(): void {
    this.strings = stringsFor(currentLocale(), currentEmailTexts());
  }

  override updated(changed: PropertyValues): void {
    this.syncButtons();
    // The user's passkeys in the e-mail field's autofill, while the sign-in view is shown.
    if (this.view === 'signin' && this.dialog.open && this.usable) this.startConditional();
    else void this.stopConditional();
    // The button that led here is gone with the old view, which would leave the focus on the page behind the
    // dialog. A view that focuses a field of its own (e.g. the password after signIn({ email })) does so later.
    if (changed.has('view') && changed.get('view') !== undefined && this.dialog.open) this.focusView();
  }

  /** Focuses the view's first field, or its heading when it has none, so keyboard and screen reader users are on it. */
  private focusView(): void {
    const field = this.renderRoot.querySelector<HTMLElement>('form input:not([hidden])');
    (field ?? this.renderRoot.querySelector<HTMLElement>('h2'))?.focus();
  }

  /** Renders the providers' buttons into their slots while the sign-in view is shown, and removes them otherwise. */
  private syncButtons(): void {
    const slots = this.dialog.open ? [...this.renderRoot.querySelectorAll<HTMLElement>('.button-slot')] : [];
    for (const [slot, button] of this.buttons) {
      if (!slots.includes(slot)) {
        button.remove();
        this.buttons.delete(slot);
      }
    }
    for (const slot of slots) {
      if (this.buttons.has(slot)) continue;
      const method = slot.dataset.button as LoginMethodId;
      const link = slot.dataset.purpose === 'link';
      const onResult = link ? (result: Result<{ user: MadauthUser }>) => this.onLinked(result) : (result: Result<{ user: MadauthUser }>) => this.finish(method, result);
      // Through the public API, as a custom login screen would.
      const rendered = Madauth.provider(method).renderButton(slot, { purpose: link ? 'link' : 'signin', onResult });
      if (rendered.isSuccess) this.buttons.set(slot, { method, remove: rendered.remove });
    }
  }

  private onDialogClose(): void {
    void this.stopConditional();
    // The sign-in view's fields stay for the next opening: a shown password must not.
    hidePasswords(this.renderRoot);
    for (const button of this.buttons.values()) button.remove();
    this.buttons.clear();
    // Closing the recovery codes counts as having seen them: the app is set up either way.
    if (this.view === 'authenticator-codes') this.completeSetup();
    if (this.dialog.returnValue !== 'done') {
      this.dispatchEvent(new CustomEvent('madauth-cancel', { bubbles: true, composed: true }));
    }
    this.dialog.returnValue = '';
    this.notice = undefined;
    this.error = null;
    // A sign-in the dialog was closed on leads nowhere any more.
    this.reauthThen = undefined;
    this.view = 'signin';
    this.busy = false;
    this.resetCode = undefined;
    this.inboxPurpose = 'verify';
    this.primary = 'password';
    this.setup = undefined;
    this.setupForSignIn = false;
    this.recoveryCodes = undefined;
    this.setupUser = undefined;
    this.useRecovery = false;
    this.setupNeedsCode = false;
    this.factors = undefined;
    this.smsPhone = undefined;
    this.pendingPhone = undefined;
    this.smsCodePurpose = 'signin';
    this.setupFactors = undefined;
    this.methodList = undefined;
    this.sessionList = undefined;
    this.secondFactors = undefined;
    this.preferredFactor = undefined;
    this.apiKeyList = undefined;
    this.apiKeyScopes = undefined;
    this.chosenScopes = 0;
    this.newApiKey = undefined;
    this.adminProviders = undefined;
    this.callbackBase = undefined;
    this.adminSettings = undefined;
    this.providerForm = undefined;
    this.removal = undefined;
    this.reauthThen = undefined;
    this.fromMethods = false;
    this.appStatus = undefined;
    this.appAction = undefined;
    this.conditionalFailed = false;
    this.clearStrength();
  }

  /**
   * Ends a sign-in attempt: closes on success, goes on with the second step when the method's policy asks
   * for it, and shows the error otherwise.
   */
  private finish(method: LoginMethodId, result: Result<{ user: MadauthUser }>): void {
    if (!result.isSuccess) {
      const pending = pendingStepOf(result.error, method);
      if (pending) {
        this.notice = undefined;
        this.error = null;
        this.continueWith(pending);
        return;
      }
      this.showError(result.error, method);
      return;
    }
    const detail: SignedInDetail = { method, user: result.user };
    this.dispatchEvent(new CustomEvent('madauth-signed-in', { detail, bubbles: true, composed: true }));
    if (!this.returnAfterReauth()) this.close();
  }

  /** The sign-in was the one again before changing a method: back to where that was. False if it wasn't. */
  private returnAfterReauth(): boolean {
    const then = this.reauthThen;
    if (!then || !this.dialog.open) return false;
    this.reauthThen = undefined;
    if (then === 'methods') this.backToMethods();
    else if (then === 'authenticator-manage') this.openAppManage();
    else if (then === 'api-key-create') void this.startApiKeyCreate();
    else if (then === 'device-code') void this.startDevice();
    else if (then === 'consent') void this.startConsent();
    // The setup starts again: its first step is what needed the sign-in.
    else if (then === 'authenticator-setup') {
      this.goTo('authenticator-setup');
      void this.startSetup();
    } else if (then === 'sms-code') this.goTo('sms-setup');
    else this.goTo(then);
    return true;
  }

  /** The recovery codes were seen: the setup is done, and a sign-in that waited for it is finished. */
  private completeSetup(): void {
    const recoveryCodes = this.recoveryCodes;
    if (!recoveryCodes) return;
    this.recoveryCodes = undefined;
    // New codes leave the app as it was: no event says it was set up, also when the dialog was closed on them.
    const action = this.appAction;
    const enabled = () => {
      if (action === 'codes') return;
      const detail: AuthenticatorEnabledDetail = { recoveryCodes };
      this.dispatchEvent(new CustomEvent('madauth-authenticator-enabled', { detail, bubbles: true, composed: true }));
    };
    if (this.fromMethods && this.dialog.open) {
      // Set up, replaced or given new codes from the list of methods: back to it.
      enabled();
      this.backToMethods(action === 'codes' ? 'codesReplaced' : action === 'replace' ? 'appReplaced' : 'added');
      return;
    }
    if (this.setupUser) {
      const detail: SignedInDetail = { method: this.primary, user: this.setupUser };
      this.dispatchEvent(new CustomEvent('madauth-signed-in', { detail, bubbles: true, composed: true }));
      if (this.returnAfterReauth()) {
        this.setupUser = undefined;
        return;
      }
    } else {
      enabled();
    }
    this.dialog.returnValue = 'done';
    if (this.dialog.open) this.dialog.close('done');
  }

  private showError(error: MadauthError, method?: LoginMethodId): void {
    this.notice = undefined;
    this.sessionError = false;
    this.error = { ...error, method };
    const detail: ErrorDetail = { ...error, method };
    this.dispatchEvent(new CustomEvent('madauth-error', { detail, bubbles: true, composed: true }));
  }

  private onMethodChosen(m: LoginMethod): void {
    if (m.id === 'authenticator' && this.authenticatorAvailable) {
      this.useRecovery = false;
      this.goTo('authenticator');
    }
    if (m.id === 'email-link' && this.emailLinkAvailable) this.goTo('email-link');
    if (m.id === 'passkey' && this.passkeyAvailable) void this.onPasskeySignIn();
  }

  /** Whether passkeys sign in on their own here: the Passkey provider, the server, and the browser. */
  private get passkeyAvailable(): boolean {
    return this.usable && Madauth.passkey.signInAvailable;
  }

  /** Whether people can sign up with a passkey alone here: passkeys sign in on their own, and the server confirms addresses. */
  private get passkeySignUpAvailable(): boolean {
    return this.passkeyAvailable && !!Madauth.passkey.policy?.signUp;
  }

  private get passwordAvailable(): boolean {
    return this.usable && !!providerFor('password');
  }

  /**
   * How the "Create account" form signs people up here, as the sign-in view's "Create account" link would:
   * a password, else a passkey, else the authenticator app; undefined when only a provider's button makes accounts.
   */
  private get signUpMethod(): 'password' | 'passkey' | 'authenticator' | undefined {
    if (this.passwordAvailable) return 'password';
    if (this.passkeySignUpAvailable) return 'passkey';
    if (this.authenticatorAvailable && Madauth.authenticator.policy?.signUp) return 'authenticator';
    return undefined;
  }

  /** Whether the authenticator app signs in on its own here (the e-mail address and a code). */
  private get authenticatorAvailable(): boolean {
    return this.usable && !!providerFor('authenticator') && !!Madauth.authenticator.policy?.signIn;
  }

  /** Whether the e-mail link is offered here: its provider is registered and the server has it on. */
  private get emailLinkAvailable(): boolean {
    return this.usable && !!providerFor('email-link') && !!Madauth.emailLink.policy;
  }

  /** Switches the view, keeping the e-mail address typed so far. */
  private goTo(view: View): void {
    const typed = this.renderRoot.querySelector<HTMLInputElement>('input[name="email"]')?.value;
    if (typed !== undefined) this.email = typed.trim();
    this.notice = undefined;
    this.error = null;
    this.view = view;
    this.conditionalFailed = false;
    this.clearStrength();
  }

  /** Rates the new password as it is typed, with the name and e-mail address on the form as the user's own words. */
  private onNewPassword(e: Event): void {
    const input = e.target as HTMLInputElement;
    const field = (name: string) => (input.form?.elements.namedItem(name) as HTMLInputElement | null)?.value.trim() ?? '';
    const password = input.value;
    const userInputs = [field('name'), field('email') || this.email].filter(Boolean);
    clearTimeout(this.rateTimer);
    const run = ++this.rateRun;
    if (!password) {
      this.passwordScore = null;
      return;
    }
    this.rateTimer = setTimeout(async () => {
      const rate = await Madauth.password.loadRating().catch(() => undefined);
      if (rate && run === this.rateRun) this.passwordScore = rate(password, userInputs);
    }, 150);
  }

  private clearStrength(): void {
    clearTimeout(this.rateTimer);
    this.rateRun++;
    this.passwordScore = null;
  }

  /** Runs one request at a time, with the buttons disabled. */
  private async run<T>(task: () => Promise<T>): Promise<T | undefined> {
    if (this.busy) return undefined;
    this.busy = true;
    this.notice = undefined;
    this.error = null;
    try {
      return await task();
    } finally {
      this.busy = false;
    }
  }

  private fields(e: Event): Record<string, string> {
    e.preventDefault();
    // Sent as a password field, so password managers offer to save it.
    hidePasswords(e.target as HTMLFormElement);
    const data = new FormData(e.target as HTMLFormElement);
    return Object.fromEntries([...data.entries()].map(([k, v]) => [k, String(v)]));
  }

  private async onSignIn(e: Event): Promise<void> {
    const { email = '', password = '' } = this.fields(e);
    this.email = email.trim();
    const result = await this.run(() => Madauth.password.signIn({ email, password }));
    if (result) this.finish('password', result);
  }

  private async onSignUp(e: Event): Promise<void> {
    const { email = '', password = '', name = '' } = this.fields(e);
    this.email = email.trim();
    const named = { email, name: name.trim() || undefined };
    const result = await this.run(() =>
      this.primary === 'authenticator'
        ? Madauth.authenticator.signUp(named)
        : this.primary === 'passkey'
          ? Madauth.passkey.signUp(named)
          : Madauth.password.signUp({ ...named, password }),
    );
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, this.primary);
      return;
    }
    this.inboxPurpose = 'verify';
    this.view = 'check-inbox';
  }

  /** The scope that confirms the address of the sign-up under way: the password's, the authenticator app's or the passkeys'. */
  private get signUpScope() {
    return this.primary === 'authenticator' ? Madauth.authenticator : this.primary === 'passkey' ? Madauth.passkey : Madauth.password;
  }

  private async onForgot(e: Event): Promise<void> {
    const { email = '' } = this.fields(e);
    this.email = email.trim();
    const result = await this.run(() => Madauth.password.sendResetEmail({ email }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'password');
      return;
    }
    this.inboxPurpose = 'reset';
    this.view = 'check-inbox';
  }

  private async onCode(e: Event): Promise<void> {
    const code = (this.fields(e).code ?? '').replace(/\s/g, '');
    if (this.inboxPurpose === 'reset') {
      // The code is checked together with the new password.
      this.resetCode = code;
      this.goTo('reset');
      return;
    }
    if (this.inboxPurpose === 'signin') {
      const result = await this.run(() => Madauth.emailLink.verify({ email: this.email, code }));
      if (result) this.finish('email-link', result);
      return;
    }
    if (this.inboxPurpose === 'confirm' || this.inboxPurpose === 'address') {
      const email = this.inboxPurpose === 'address' ? this.email : undefined;
      const result = await this.run(() => Madauth.provider(this.primary).verifyEmail({ code, email }));
      if (result) this.finish(this.primary, result);
      return;
    }
    const result = await this.run(() => this.signUpScope.verifyEmail({ email: this.email, code }));
    if (result) this.finish(this.primary, result);
  }

  private async onReset(e: Event): Promise<void> {
    const { password = '' } = this.fields(e);
    const code = this.resetCode;
    const result = await this.run(() =>
      Madauth.password.confirmReset(code ? { newPassword: password, email: this.email, code } : { newPassword: password }),
    );
    if (!result) return;
    if (!result.isSuccess && result.error.code === 'code_invalid') {
      // Back to the code field, so it can be corrected.
      this.resetCode = undefined;
      this.view = 'check-inbox';
    }
    this.finish('password', result);
  }

  private async resend(purpose: 'verify' | 'reset' | 'signin' | 'confirm' | 'address'): Promise<void> {
    const email = this.email;
    const result = await this.run(() =>
      purpose === 'verify'
        ? this.signUpScope.sendVerificationEmail({ email })
        : purpose === 'confirm' || purpose === 'address'
          ? Madauth.provider(this.primary).sendVerificationEmail(purpose === 'address' ? { email } : {})
          : purpose === 'reset'
            ? Madauth.password.sendResetEmail({ email })
            : Madauth.emailLink.send({ email }),
    );
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, purpose === 'verify' || purpose === 'confirm' || purpose === 'address' ? this.primary : purpose === 'reset' ? 'password' : 'email-link');
      return;
    }
    this.inboxPurpose = purpose;
    this.view = 'check-inbox';
    this.notice = (strings) => strings.emailSentAgain;
  }

  private get viewTitle(): string {
    const s = this.strings;
    switch (this.view) {
      case 'passkey':
        return s.passkeyStep.heading;
      case 'passkey-setup':
        return s.passkeySetup.heading;
      case 'methods':
        return s.methodsView.heading;
      case 'add-password':
        return s.addPassword.heading;
      case 'change-password':
        return s.changePassword.heading;
      case 'change-email':
      case 'change-email-code':
        return s.changeEmail.heading;
      case 'admin-providers':
        return s.adminView.heading;
      case 'admin-add':
        return s.adminView.add;
      case 'admin-provider':
        return this.providerForm?.provider?.name ?? s.adminView.addHeading(s.adminView.kinds[this.providerForm?.preset ?? this.providerForm?.kind ?? 'oidc']);
      case 'admin-remove':
        return s.adminView.removeHeading(this.removal?.provider.name ?? '');
      case 'api-keys':
        return s.apiKeysView.heading;
      case 'device-code':
      case 'device-approve':
      case 'device-done':
        return s.deviceView.heading;
      case 'consent':
      case 'consent-done':
        return s.consentView.heading;
      case 'api-key-create':
        return s.apiKeyCreate.heading;
      case 'api-key-created':
        return s.apiKeyCreated.heading;
      case 'signup':
        return s.createAccount;
      case 'check-inbox':
        return s.checkInbox;
      case 'email-address':
        return s.addressStep.heading;
      case 'forgot':
        return s.resetPassword;
      case 'reset':
        return s.chooseNewPassword;
      case 'authenticator':
        return s.methods.authenticator.label;
      case 'authenticator-code':
        return s.authenticatorCode.heading;
      case 'authenticator-setup':
        return s.authenticatorSetup.heading;
      case 'authenticator-codes':
        return s.authenticatorCodes.heading;
      case 'authenticator-manage':
        return s.appManage.heading;
      case 'authenticator-confirm':
        return s.appManage.actions[this.appAction ?? 'codes'];
      case 'email-link':
        return s.emailLink.heading;
      case 'sms-code':
        return s.smsCode.heading;
      case 'sms-setup':
      case 'sms-setup-code':
        return s.smsSetup.heading;
      default:
        return this.heading || s.signIn;
    }
  }

  /** What the dialog tells the user; the technical details are in the `madauth-error` event and the console. */
  private errorText(error: MadauthError & { method?: LoginMethodId }): string {
    const s = this.strings;
    // Written by the operator's sign-up check, which gets the user's locale.
    if (error.code === 'signup_rejected') return error.message;
    if (error.code === 'weak_password') {
      return s.weakPassword(error.message, { minLength: error.minLength, minScore: error.minScore });
    }
    if (error.code === 'too_many_attempts') return s.tooManyAttempts(error.message);
    if (error.code === 'temporarily_unavailable') {
      return this.view === 'signup' ? s.signUpUnavailable : this.view.startsWith('sms') ? s.smsUnavailable : s.emailsUnavailable;
    }
    if (error.code === 'email_unverified' && error.method === 'password') return s.confirmEmailFirst;
    if (error.code === 'codes_locked' && this.inboxPurpose === 'reset') return s.resetCodesLocked;
    if (error.code === 'reauth_required' && this.view === 'api-key-create') return s.apiKeyCreate.reauth;
    if (error.code === 'reauth_required' && this.view === 'methods' && this.sessionError) return s.methodsView.sessions.reauth;
    if (error.code === 'reauth_required' && this.view.startsWith('admin-')) return s.adminView.reauth;
    if (error.code === 'reauth_required' && this.view === 'consent') return s.consentView.reauth;
    // What the server found wrong with a provider or the settings, for the admin: its message says what to change.
    if ((error.code === 'invalid_provider' || error.code === 'invalid_settings') && this.view.startsWith('admin-')) return error.message;
    if (error.code === 'invalid_credentials' && error.method === 'authenticator') return s.authenticatorInvalid;
    if (error.code === 'invalid_credentials' && this.view === 'change-password') return s.changePassword.wrongCurrent;
    if (error.code === 'too_soon' && this.view === 'change-email') return s.changeEmail.tooSoon;
    if (error.code === 'reauth_required' && this.view === 'change-email') return s.changeEmail.reauth;
    if (error.code === 'other_method' && error.methods?.length) {
      // The provider that was refused, when a provider's sign-in got the error.
      const instead = error.method && isProviderMethod(error.method) ? nameOfMethod(error.method, s) : undefined;
      return s.otherMethod(error.methods.map((method) => nameOfMethod(method, s)).join(s.orList), instead);
    }
    const texts: Partial<Record<MadauthErrorCode, string>> = s.errors;
    return texts[error.code] ?? s.errorFallback;
  }

  override render() {
    const s = this.strings;
    return html`
      <dialog part="dialog" lang=${languageOf(currentLocale())} @close=${this.onDialogClose}>
        <div class="panel">
          <header>
            <h2 tabindex="-1">${this.viewTitle}</h2>
            <button class="close" type="button" aria-label=${s.close} @click=${() => this.dialog.close()}>
              ${closeIcon}
            </button>
          </header>
          ${this.notice
            ? html`<p class="notice" role="status">${infoIcon}<span>${this.notice(s)}</span></p>`
            : null}
          ${this.error ? this.renderError(this.error) : null}
          ${this.renderView()}
          <footer part="branding" class="branding">
            ${s.by} <a href="https://madauth.com" target="_blank" rel="noopener" aria-label=${s.madauthLink}>madAuth</a>
          </footer>
        </div>
      </dialog>
    `;
  }

  private renderError(error: MadauthError & { method?: LoginMethodId }) {
    const resend = error.code === 'email_unverified' && error.method === 'password' && this.view === 'signin';
    const restart = error.code === 'setup_expired' && this.view === 'authenticator-setup';
    const restartSms = error.code === 'setup_expired' && this.view === 'sms-setup-code';
    const reauth = error.code === 'reauth_required' && isChangeView(this.view);
    return html`
      <div class="notice error" part="error" role="alert" data-code=${error.code}>
        ${infoIcon}
        <span>
          ${this.errorText(error)}
          ${resend
            ? html`<button class="link" part="link" type="button" data-action="resend-verification" ?disabled=${this.busy}
                @click=${() => this.resend('verify')}>${this.strings.sendEmailAgain}</button>`
            : null}
          ${restart
            ? html`<button class="link" part="link" type="button" data-action="restart-setup" ?disabled=${this.busy}
                @click=${() => this.startSetup()}>${this.strings.authenticatorSetup.startAgain}</button>`
            : null}
          ${restartSms
            ? html`<button class="link" part="link" type="button" data-action="restart-sms-setup" ?disabled=${this.busy}
                @click=${() => this.startSmsSetup({ phone: this.pendingPhone ?? '' })}>${this.strings.authenticatorSetup.startAgain}</button>`
            : null}
          ${reauth
            ? html`<button class="link" part="link" type="button" data-action="sign-in-again" @click=${() => this.signInAgain()}>${this.strings.signInAgain}</button>`
            : null}
        </span>
      </div>
    `;
  }

  private renderView() {
    switch (this.view) {
      case 'signup':
        return this.renderSignUp();
      case 'check-inbox':
        return this.renderCheckInbox();
      case 'email-address':
        return this.renderEmailAddress();
      case 'forgot':
        return this.renderForgot();
      case 'reset':
        return this.renderReset();
      case 'authenticator':
        return this.renderAuthenticator();
      case 'authenticator-code':
        return this.renderAuthenticatorCode();
      case 'authenticator-setup':
        return this.renderAuthenticatorSetup();
      case 'authenticator-codes':
        return this.renderAuthenticatorCodes();
      case 'authenticator-manage':
        return this.renderAppManage();
      case 'authenticator-confirm':
        return this.renderAppConfirm();
      case 'email-link':
        return this.renderEmailLink();
      case 'sms-code':
        return this.renderSmsCode();
      case 'sms-setup':
        return this.renderSmsSetup();
      case 'sms-setup-code':
        return this.renderSmsSetupCode();
      case 'passkey':
        return this.renderPasskeyStep();
      case 'passkey-setup':
        return this.renderPasskeySetup();
      case 'methods':
        return this.renderMethods();
      case 'add-password':
        return this.renderAddPassword();
      case 'change-password':
        return this.renderChangePassword();
      case 'change-email':
        return this.renderChangeEmail();
      case 'change-email-code':
        return this.renderChangeEmailCode();
      case 'api-keys':
        return this.renderApiKeys();
      case 'device-code':
        return this.renderDeviceCode();
      case 'device-approve':
        return this.renderDeviceApprove();
      case 'device-done':
        return this.renderDeviceDone();
      case 'consent':
        return this.renderConsent();
      case 'consent-done':
        return this.renderConsentDone();
      case 'api-key-create':
        return this.renderApiKeyCreate();
      case 'api-key-created':
        return this.renderApiKeyCreated();
      case 'admin-providers':
        return this.renderAdminProviders();
      case 'admin-add':
        return this.renderAdminAdd();
      case 'admin-provider':
        return this.renderProviderForm();
      case 'admin-remove':
        return this.renderAdminRemove();
      default:
        return this.renderSignInView();
    }
  }

  /**
   * Once madAuth is ready, only the methods whose provider was passed to Madauth.initialize (and not left out
   * because the server doesn't offer them) are listed, all at once. The authenticator app is listed only when
   * it signs in on its own here.
   */
  private get offered(): LoginMethod[] {
    return this.usable
      ? loginMethods.filter(
          (m) =>
            providerFor(m.id) &&
            (m.id !== 'authenticator' || this.authenticatorAvailable) &&
            (m.id !== 'email-link' || this.emailLinkAvailable) &&
            (m.id !== 'passkey' || this.passkeyAvailable),
        )
      : [];
  }

  private renderSignInView() {
    const offered = this.offered;
    // The passkey's button comes first, then the providers with a button of their own, see providerSlots.
    const passkey = offered.find((m) => m.id === 'passkey');
    const branded = offered.filter((m) => !!providerFor(m.id)?.renderButton);
    const buttons = [...(passkey ? [this.renderPasskeyButton(passkey)] : []), ...this.providerSlots(branded)];
    const password = offered.find((m) => m.id === 'password');
    const others = offered.filter((m) => !branded.includes(m) && m !== password && m !== passkey);
    const s = this.strings;
    // Without the password form and its link, the sign-up with a passkey is offered under the buttons.
    const passkeySignUp = !password && this.passkeySignUpAvailable;
    return html`
      ${buttons.length ? html`<div class="buttons">${buttons}</div>` : null}
      ${passkeySignUp ? html`<p class="links">${this.questionLink(s.noAccount, 'signup', () => this.startSignUp('passkey'))}</p>` : null}
      ${buttons.length && password ? html`<div class="divider">${s.or}</div>` : null}
      ${password ? this.renderPassword(password) : null}
      ${others.length
        ? html`
            <section class="others">
              ${buttons.length || password ? html`<h3>${s.otherWays}</h3>` : null}
              <ul>
                ${others.map((m) => html`<li>${this.renderRow(m)}</li>`)}
              </ul>
            </section>
          `
        : null}
    `;
  }

  private renderPasskeyButton(m: LoginMethod) {
    return html`
      <button part="method" class="passkey" type="button" title=${this.strings.methods.passkey.description} data-method=${m.id}
        @click=${() => this.onMethodChosen(m)}>
        ${passkeyIcons}
        <span class="label">${this.strings.signInWithPasskey}</span>
      </button>
    `;
  }

  /** The slots of the providers' buttons: Google and GitHub among `branded`, then the OpenID Connect providers in the server's order. */
  private providerSlots(branded: LoginMethod[]) {
    return [...branded.map((m) => m.id), ...(this.usable ? providerMethods() : [])].map((method) => this.renderButtonSlot(method));
  }

  private renderButtonSlot(method: LoginMethodId) {
    const s = this.strings;
    const title = isBuiltInMethodId(method) ? s.methods[method].description : s.useAccount(nameOfMethod(method, s));
    // The provider's button is rendered here through Madauth.provider(method), see syncButtons.
    return html`<div class="button-slot ${method}-slot" data-button=${method} title=${title}></div>`;
  }

  private renderPassword(m: LoginMethod) {
    const s = this.strings;
    return html`
      <form part="form" class="signin" @submit=${(e: Event) => this.onSignIn(e)}>
        ${this.emailField({ withPassword: true })}
        ${this.passwordField('password', s.password)}
        <button part="method" class="submit" type="submit" data-method=${m.id} ?disabled=${this.busy}>
          <span class="label">${s.signIn}</span>
        </button>
      </form>
      ${this.passwordAvailable
        ? html`
            <p class="links">
              <button class="link" part="link" type="button" data-action="forgot" @click=${() => this.goTo('forgot')}>
                ${s.forgotPassword}
              </button>
              ${this.questionLink(s.noAccount, 'signup', () => this.startSignUp('password'))}
            </p>
          `
        : null}
    `;
  }

  /** To the "Create account" form, with a password, or with the authenticator app or a passkey alone. */
  private startSignUp(method: 'password' | 'authenticator' | 'passkey'): void {
    this.primary = method;
    this.goTo('signup');
  }

  private renderSignUp() {
    const s = this.strings;
    const withPassword = this.primary !== 'authenticator' && this.primary !== 'passkey';
    const hint = this.primary === 'authenticator' ? s.authenticatorSignUpHint : this.primary === 'passkey' ? s.passkeySignUpHint : null;
    // A provider (Google, GitHub) signs up a new user as well, so its button is offered here too: this form
    // makes an account with a password (or the app, or a passkey) only.
    const slots = this.providerSlots(this.offered.filter((m) => !!providerFor(m.id)?.renderButton));
    // The e-mail link signs up a new address too, so someone who opened the dialog on this form finds it
    // here as well, not only on the sign-in form.
    const others = this.offered.filter((m) => m.id === 'email-link');
    // The switch between a password and a passkey, when both sign people up here.
    const instead =
      this.primary === 'password' && this.passkeySignUpAvailable
        ? html`<button class="link" part="link" type="button" data-action="use-passkey-signup" @click=${() => this.startSignUp('passkey')}>${s.passkeySignUpInstead}</button>`
        : this.primary === 'passkey' && this.passwordAvailable
          ? html`<button class="link" part="link" type="button" data-action="use-password-signup" @click=${() => this.startSignUp('password')}>${s.passwordSignUpInstead}</button>`
          : null;
    return html`
      ${slots.length ? html`<div class="buttons">${slots}</div><div class="divider">${s.or}</div>` : null}
      ${hint ? html`<p class="hint">${hint}</p>` : null}
      <form part="form" class="signup" @submit=${this.onSignUp}>
        ${this.emailField({ withPassword })}
        ${withPassword ? this.passwordField('new-password', s.password) : null}
        <div class="field">
          <label for="name">${s.name} <span class="optional">${s.optional}</span></label>
          <input part="input" id="name" name="name" type="text" autocomplete="name" />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.createAccount}</span>
        </button>
      </form>
      <p class="links">${instead}${this.questionLink(s.haveAccount, 'back', () => this.goTo('signin'))}</p>
      ${others.length
        ? html`
            <section class="others">
              <h3>${s.otherWaysSignUp}</h3>
              <ul>
                ${others.map((m) => html`<li>${this.renderRow(m)}</li>`)}
              </ul>
            </section>
          `
        : null}
    `;
  }

  // --- The authenticator app ---

  /** The field for the code from the app, or for a recovery code. */
  private codeField() {
    const s = this.strings;
    return this.useRecovery
      ? html`
          <div class="field">
            <label for="recovery-code">${s.recoveryCode}</label>
            <input part="input" id="recovery-code" name="recoveryCode" type="text" autocomplete="off" spellcheck="false" />
          </div>
        `
      : html`
          <div class="field">
            <label for="code">${s.appCode}</label>
            ${this.appCodeInput()}
            <p class="hint">${s.authenticatorHint}</p>
          </div>
        `;
  }

  /** A form that asks for a code from the app, or a recovery code ({@link codeField}), with its submit button. */
  private codeForm(name: string, onSubmit: (e: Event) => void, label: string) {
    return html`
      <form part="form" class=${name} @submit=${onSubmit}>
        ${this.codeField()}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${label}</span>
        </button>
      </form>
    `;
  }

  /** The input for the code from the app, in {@link codeField} and in the setup; {@link codeAutocomplete} applies. */
  private appCodeInput() {
    return html`<input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete=${this.codeAutocomplete || 'off'} maxlength="7" />`;
  }

  /** The methods whose sign-in asks for a second factor, but `except`, as a sentence names them: e.g. "Google or a password". */
  private secondFactorAsks(except?: LoginMethodId): string {
    const s = this.strings;
    return (Madauth.authenticator.policy?.secondFactorFor ?? []).filter((method) => method !== except).map((method) => nameOfMethod(method, s)).join(s.orList);
  }

  /** What was typed into {@link codeField}, as the scope takes it. */
  private codeOptions(fields: Record<string, string>): { code: string } | { recoveryCode: string } {
    return this.useRecovery ? { recoveryCode: (fields.recoveryCode ?? '').trim() } : { code: (fields.code ?? '').replace(/\s/g, '') };
  }

  private toggleRecoveryLink() {
    const s = this.strings;
    return html`
      <button class="link" part="link" type="button" data-action="toggle-recovery" @click=${() => (this.useRecovery = !this.useRecovery)}>
        ${this.useRecovery ? s.useApp : s.useRecoveryCode}
      </button>
    `;
  }

  /** Signing in with the app alone: the e-mail address and a code. */
  private renderAuthenticator() {
    const s = this.strings;
    return html`
      <form part="form" class="authenticator" @submit=${this.onAuthenticatorSignIn}>
        ${this.emailField()}
        ${this.codeField()}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.signIn}</span>
        </button>
      </form>
      <p class="links">
        ${this.toggleRecoveryLink()}
        ${Madauth.authenticator.policy?.signUp
          ? this.questionLink(s.noAccount, 'signup', () => this.startSignUp('authenticator'))
          : null}
        <button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${s.backToSignIn}</button>
      </p>
    `;
  }

  private async onAuthenticatorSignIn(e: Event): Promise<void> {
    const fields = this.fields(e);
    this.email = (fields.email ?? '').trim();
    const result = await this.run(() => Madauth.authenticator.signIn({ email: this.email, ...this.codeOptions(fields) }));
    if (result) this.finish('authenticator', result);
  }

  /** The second step after a password, Google, GitHub or e-mail link sign-in. */
  private renderAuthenticatorCode() {
    const s = this.strings;
    return html`
      <p class="lead">${this.setupNeedsCode ? s.authenticatorCode.replaceLead : s.authenticatorCode.lead}</p>
      ${this.codeForm('authenticator-code', this.onAuthenticatorVerify, s.continue)}
      <p class="links">
        ${this.toggleRecoveryLink()}
        ${this.setupNeedsCode ? null : this.stepAlternatives('authenticator')}
        ${this.setupNeedsCode
          ? html`<button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>`
          : html`<button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${s.backToSignIn}</button>`}
      </p>
    `;
  }

  private async onAuthenticatorVerify(e: Event): Promise<void> {
    const fields = this.fields(e);
    // Replacing an app: the code is for the current one, and the setup starts once it agrees.
    if (this.setupNeedsCode) return this.startSetup(this.codeOptions(fields));
    const result = await this.run(() => Madauth.authenticator.verify(this.codeOptions(fields)));
    if (!result) return;
    if (!result.isSuccess && result.error.code === 'challenge_expired') {
      // The sign-in starts over.
      this.goTo('signin');
      this.showError(result.error, this.primary);
      return;
    }
    this.finish(this.primary, result);
  }

  /** Setting the app up: the QR code (and the key as text), and the first code from the app. */
  private renderAuthenticatorSetup() {
    const s = this.strings;
    const setup = this.setup;
    const asks = this.secondFactorAsks();
    return html`
      <p class="lead">${this.setupForSignIn ? s.authenticatorSetup.requiredLead : s.authenticatorSetup.lead}</p>
      ${!this.setupForSignIn && asks ? html`<p class="hint">${s.authenticatorSetup.effects.secondFactor(asks)}</p>` : null}
      ${setup
        ? html`
            <svg part="qr" class="qr" viewBox=${qrViewBox(setup.qr.size)} role="img" aria-label=${s.authenticatorSetup.qrLabel} shape-rendering="crispEdges">
              <path d=${setup.qr.d} fill="currentColor" />
            </svg>
            <p class="hint">${s.authenticatorSetup.cantScan} <code class="secret">${groupSecret(setup.secret)}</code></p>
            <form part="form" class="authenticator-setup" @submit=${this.onConfirmSetup}>
              <div class="field">
                <label for="code">${s.appCode}</label>
                ${this.appCodeInput()}
              </div>
              <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
                <span class="label">${s.authenticatorSetup.turnOn}</span>
              </button>
            </form>
          `
        : this.busy
          ? html`<p class="hint" role="status">${s.loading}</p>`
          : null}
      <p class="links">
        ${this.setupAlternatives('authenticator')}
        <button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>
      </p>
    `;
  }

  /** In the setup step of a sign-in: links to set up the other factors the user can choose from instead of `current`. */
  private setupAlternatives(current: SecondFactor) {
    if (!this.setupForSignIn) return null;
    const s = this.strings;
    const links = { passkey: ['use-passkey-setup', s.passkeySetup.useInstead], authenticator: ['use-app-setup', s.smsSetup.useAppInstead], sms: ['use-phone', s.smsSetup.usePhone] } as const;
    return (this.setupFactors ?? []).filter((factor) => factor !== current).map((factor) => {
      const [action, text] = links[factor];
      return html`<button class="link" part="link" type="button" data-action=${action} @click=${() => this.startFactorSetup(factor)}>${text}</button>`;
    });
  }

  /**
   * Asks the server for a new key and shows it: the first step of the setup, also after "Start again". A
   * user who has an app already is sent to the code step first, which calls this again with the code.
   */
  private async startSetup(current?: CodeOptions): Promise<void> {
    this.setup = undefined;
    const result = await this.run(() => Madauth.authenticator.startSetup(current));
    if (!result) return;
    if (!result.isSuccess) {
      if (result.error.code === 'code_required') {
        this.setupNeedsCode = true;
        this.useRecovery = false;
        this.view = 'authenticator-code';
        return;
      }
      this.showError(result.error, 'authenticator');
      // Nothing the user can do here: the caller of showSetUpAuthenticatorDialog() learns it as well.
      if (!this.setupForSignIn && (result.error.code === 'no_session' || result.error.code === 'method_disabled')) {
        const detail: AuthenticatorFailedDetail = { error: result.error };
        this.dispatchEvent(new CustomEvent('madauth-authenticator-failed', { detail, bubbles: true, composed: true }));
      }
      return;
    }
    this.setupNeedsCode = false;
    this.notice = undefined;
    this.error = null;
    this.view = 'authenticator-setup';
    this.setup = { secret: result.secret, qr: qrModules(result.uri) };
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLInputElement>('form.authenticator-setup input[name="code"]')?.focus();
  }

  private async onConfirmSetup(e: Event): Promise<void> {
    const code = (this.fields(e).code ?? '').replace(/\s/g, '');
    const result = await this.run(() => Madauth.authenticator.confirmSetup({ code }));
    if (!result) return;
    if (!result.isSuccess) {
      // The key on the screen is of no use any more; "Start again" gets a new one.
      if (result.error.code === 'setup_expired') this.setup = undefined;
      this.showError(result.error, 'authenticator');
      return;
    }
    this.recoveryCodes = result.recoveryCodes;
    this.setupUser = result.user;
    this.setup = undefined;
    this.goTo('authenticator-codes');
  }

  /** The recovery codes, shown once. */
  private renderAuthenticatorCodes() {
    const s = this.strings;
    return html`
      <p class="lead">${s.authenticatorCodes.lead}</p>
      <ol part="codes" class="codes">
        ${(this.recoveryCodes ?? []).map((code) => html`<li><code>${code}</code></li>`)}
      </ol>
      <button part="method" class="submit" type="button" data-action="saved" @click=${() => this.completeSetup()}>
        <span class="label">${s.authenticatorCodes.saved}</span>
      </button>
    `;
  }

  // --- SMS codes ---

  /** The second step with a code by SMS: the view, and the SMS itself. */
  private async startSmsStep(): Promise<void> {
    this.smsCodePurpose = 'signin';
    this.smsPhone = undefined;
    this.notice = undefined;
    this.error = null;
    this.view = 'sms-code';
    await this.sendSms();
  }

  /** Asks the server to send the code to the user's number, and shows where it went. */
  private async sendSms(again = false): Promise<void> {
    const result = await this.run(() => Madauth.sms.send());
    if (!result) return;
    if (!result.isSuccess) {
      // The sign-in starts over.
      if (result.error.code === 'challenge_expired') this.goTo('signin');
      this.showError(result.error, this.primary);
      return;
    }
    this.smsPhone = result.phone;
    if (again) this.notice = (strings) => strings.smsCode.sentAgain;
  }

  /** The second step after a sign-in, or the current number agreeing to be replaced. */
  private renderSmsCode() {
    const s = this.strings;
    const replacing = this.smsCodePurpose === 'replace';
    const phone = this.smsPhone;
    return html`
      <p class="lead">${phone ? (replacing ? s.smsCode.replaceLead(phone) : s.smsCode.lead(phone)) : s.smsCode.sending}</p>
      <form part="form" class="sms-code" @submit=${this.onSmsVerify}>
        <div class="field">
          <label for="code">${s.code}</label>
          <input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.continue}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="resend-sms" ?disabled=${this.busy} @click=${() => this.sendSms(true)}>
          ${s.smsCode.sendAgain}
        </button>
        ${replacing ? null : this.stepAlternatives('sms')}
        ${replacing
          ? html`<button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>`
          : html`<button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${s.backToSignIn}</button>`}
      </p>
    `;
  }

  /** In the second step: links to the user's other second factors, instead of `current`. */
  private stepAlternatives(current: SecondFactor) {
    const s = this.strings;
    const links = {
      passkey: ['use-passkey', s.usePasskey, () => this.goTo('passkey')],
      authenticator: ['use-app', s.useApp, () => this.switchToApp()],
      sms: ['use-sms', s.useSms, () => void this.startSmsStep()],
    } as const;
    return SECOND_FACTORS.filter((factor) => factor !== current && this.factors?.includes(factor)).map((factor) => {
      const [action, text, go] = links[factor];
      return html`<button class="link" part="link" type="button" data-action=${action} @click=${go}>${text}</button>`;
    });
  }

  /** From the SMS step to the app's code: the user has both. */
  private switchToApp(): void {
    this.useRecovery = false;
    this.setupNeedsCode = false;
    this.goTo('authenticator-code');
  }

  private async onSmsVerify(e: Event): Promise<void> {
    const code = (this.fields(e).code ?? '').replace(/\s/g, '');
    // Replacing the number: the code is for the current one, and the new one's setup starts once it agrees.
    if (this.smsCodePurpose === 'replace') return this.startSmsSetup({ phone: this.pendingPhone ?? '', code });
    const result = await this.run(() => Madauth.sms.verify({ code }));
    if (!result) return;
    if (!result.isSuccess && result.error.code === 'challenge_expired') {
      // The sign-in starts over.
      this.goTo('signin');
      this.showError(result.error, this.primary);
      return;
    }
    this.finish(this.primary, result);
  }

  /** Adding a phone number: the number, then (next view) the code sent to it. */
  private renderSmsSetup() {
    const s = this.strings;
    const asks = this.secondFactorAsks();
    return html`
      <p class="lead">${this.setupForSignIn ? s.smsSetup.requiredLead : s.smsSetup.lead}</p>
      ${!this.setupForSignIn && asks ? html`<p class="hint">${s.smsSetup.effect(asks)}</p>` : null}
      <form part="form" class="sms-setup" @submit=${this.onSmsSetup}>
        <div class="field">
          <label for="phone">${s.smsSetup.phone}</label>
          <input part="input" id="phone" name="phone" type="tel" inputmode="tel" autocomplete="tel" .value=${this.pendingPhone ?? ''} />
          <p class="hint">${s.smsSetup.phoneHint}</p>
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.smsSetup.sendCode}</span>
        </button>
      </form>
      <p class="links">
        ${this.setupAlternatives('sms')}
        <button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onSmsSetup(e: Event): Promise<void> {
    const { phone = '' } = this.fields(e);
    this.pendingPhone = phone.trim();
    await this.startSmsSetup({ phone: this.pendingPhone });
  }

  /**
   * Asks the server to send the code to the new number, also for "send again" and after the current
   * number agreed (`code`). A user who has a number already is sent to the code view first, which calls
   * this again with the code.
   */
  private async startSmsSetup(options: { phone: string; code?: string }): Promise<void> {
    const result = await this.run(() => Madauth.sms.setUp(options));
    if (!result) return;
    if (!result.isSuccess) {
      if (result.error.code === 'code_required') {
        this.smsCodePurpose = 'replace';
        this.smsPhone = undefined;
        this.notice = undefined;
        this.error = null;
        this.view = 'sms-code';
        await this.sendSms();
        return;
      }
      this.showError(result.error);
      // Nothing the user can do here: the caller of showSetUpSmsDialog() learns it as well.
      if (!this.setupForSignIn && (result.error.code === 'no_session' || result.error.code === 'method_disabled' || result.error.code === 'flow_not_enabled')) {
        const detail: SmsFailedDetail = { error: result.error };
        this.dispatchEvent(new CustomEvent('madauth-sms-failed', { detail, bubbles: true, composed: true }));
      }
      return;
    }
    this.smsCodePurpose = 'signin';
    this.smsPhone = result.phone;
    this.notice = undefined;
    this.error = null;
    this.view = 'sms-setup-code';
    await this.updateComplete;
    this.renderRoot.querySelector<HTMLInputElement>('form.sms-setup-code input[name="code"]')?.focus();
  }

  /** The code that confirms the new number. */
  private renderSmsSetupCode() {
    const s = this.strings;
    return html`
      <p class="lead">${s.smsSetup.codeLead(this.smsPhone ?? '')}</p>
      <form part="form" class="sms-setup-code" @submit=${this.onSmsConfirm}>
        <div class="field">
          <label for="code">${s.code}</label>
          <input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.smsSetup.confirm}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="resend-sms" ?disabled=${this.busy}
          @click=${() => this.startSmsSetup({ phone: this.pendingPhone ?? '' })}>${s.smsCode.sendAgain}</button>
        <button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onSmsConfirm(e: Event): Promise<void> {
    const code = (this.fields(e).code ?? '').replace(/\s/g, '');
    const result = await this.run(() => Madauth.sms.confirmSetup({ code }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    // The setup finished a sign-in: the user is in.
    if (result.user) {
      this.finish(this.primary, { isSuccess: true, user: result.user });
      return;
    }
    const detail: SmsEnabledDetail = { phone: this.smsPhone ?? '' };
    this.dispatchEvent(new CustomEvent('madauth-sms-enabled', { detail, bubbles: true, composed: true }));
    this.dialog.returnValue = 'done';
    if (this.dialog.open) this.dialog.close('done');
  }

  // --- Passkeys ---

  /** Signs in with a passkey alone: the browser's passkey dialog. */
  private async onPasskeySignIn(): Promise<void> {
    // The browser takes one passkey request at a time: the autofill's has to be over first.
    await this.stopConditional();
    // Finished while still busy: a sign-in closes the dialog before the autofill could start again.
    await this.run(async () => {
      const result = await Madauth.passkey.signIn();
      // Closing the browser's dialog is no error worth showing.
      if (!result.isSuccess && result.error.code === 'cancelled') return;
      this.finish('passkey', result);
    });
  }

  /**
   * Offers the user's passkeys in the e-mail field's autofill while the sign-in view is shown: the browser
   * waits for a pick, which signs in. Stopped when the view goes or another sign-in starts, and started over
   * before the server's ceremony expires, since the browser may wait longer.
   */
  private startConditional(): void {
    // While busy, a sign-in runs, perhaps the passkey's own: the browser takes one passkey request at a time.
    if (this.conditional || this.conditionalFailed || this.busy || !this.passkeyAvailable) return;
    const abort = new AbortController();
    const renew = setTimeout(() => {
      if (this.conditional?.abort !== abort) return;
      void this.stopConditional().then(() => {
        if (this.view === 'signin' && this.dialog.open) this.startConditional();
      });
    }, CONDITIONAL_RENEW_MS);
    const done = this.waitForPick(abort).finally(() => clearTimeout(renew));
    this.conditional = { abort, done };
  }

  private async waitForPick(abort: AbortController): Promise<void> {
    if (!(await Madauth.passkey.conditionalAvailable()) || abort.signal.aborted) return;
    const result = await Madauth.passkey.signIn({ conditional: true, signal: abort.signal });
    if (abort.signal.aborted || this.conditional?.abort !== abort) return;
    this.conditional = undefined;
    // A passkey the server doesn't know is forgotten by the browser: the autofill may offer the others.
    if (!result.isSuccess && result.error.code !== 'passkey_unknown') this.conditionalFailed = true;
    if (!result.isSuccess && result.error.code === 'cancelled') return;
    this.finish('passkey', result);
  }

  /** Ends the autofill's wait; resolves once the browser has let go of it, so another passkey request can start. */
  private stopConditional(): Promise<void> {
    const conditional = this.conditional;
    this.conditional = undefined;
    conditional?.abort.abort();
    return conditional?.done ?? Promise.resolve();
  }

  /** The second step with a passkey. */
  private renderPasskeyStep() {
    const s = this.strings;
    return html`
      <p class="lead">${s.passkeyStep.lead}</p>
      <button part="method" class="submit" type="button" data-action="verify-passkey" ?disabled=${this.busy} @click=${() => this.onPasskeyVerify()}>
        <span class="label">${s.passkeyStep.button}</span>
      </button>
      <p class="links">
        ${this.stepAlternatives('passkey')}
        <button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${s.backToSignIn}</button>
      </p>
    `;
  }

  private async onPasskeyVerify(): Promise<void> {
    const result = await this.run(() => Madauth.passkey.verify());
    if (!result) return;
    if (!result.isSuccess && result.error.code === 'challenge_expired') {
      // The sign-in starts over.
      this.goTo('signin');
      this.showError(result.error, this.primary);
      return;
    }
    this.finish(this.primary, result);
  }

  /** Creating a passkey: for the signed-in user, or as the setup step of a sign-in. */
  private renderPasskeySetup() {
    const s = this.strings;
    const asks = this.secondFactorAsks('passkey');
    return html`
      <p class="lead">${!this.setupForSignIn ? s.passkeySetup.lead : this.primary === 'passkey' ? s.passkeySetup.signUpLead : s.passkeySetup.requiredLead}</p>
      ${!this.setupForSignIn && Madauth.passkey.policy?.signIn ? html`<p class="hint">${s.passkeySetup.signsIn}</p>` : null}
      ${!this.setupForSignIn && asks ? html`<p class="hint">${s.passkeySetup.effect(asks)}</p>` : null}
      <form part="form" class="passkey-setup" @submit=${this.onPasskeyCreate}>
        <div class="field">
          <label for="passkey-name">${s.passkeySetup.name} <span class="optional">${s.optional}</span></label>
          <input part="input" id="passkey-name" name="name" type="text" autocomplete="off" maxlength="64" />
          <p class="hint">${s.passkeySetup.nameHint}</p>
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.passkeySetup.create}</span>
        </button>
      </form>
      <p class="links">
        ${this.setupAlternatives('passkey')}
        ${this.fromMethods
          ? html`<button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.cancel}</button>`
          : html`<button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${s.cancel}</button>`}
      </p>
    `;
  }

  private async onPasskeyCreate(e: Event): Promise<void> {
    const name = (this.fields(e).name ?? '').trim();
    const result = await this.run(() => Madauth.passkey.add(name ? { name } : {}));
    if (!result) return;
    if (!result.isSuccess) {
      // A sign-up with a passkey whose policy asks for a second factor goes on with its setup.
      if (nextStep(result.error)) this.finish(this.primary, result);
      else if (result.error.code !== 'cancelled') this.showError(result.error, 'passkey');
      return;
    }
    // The setup finished a sign-in: the user is in.
    if (result.user) {
      this.finish(this.primary, { isSuccess: true, user: result.user });
      return;
    }
    const detail: PasskeyAddedDetail = { passkey: result.passkey };
    this.dispatchEvent(new CustomEvent('madauth-passkey-added', { detail, bubbles: true, composed: true }));
    if (this.fromMethods) {
      this.backToMethods('added');
      return;
    }
    this.dialog.returnValue = 'done';
    if (this.dialog.open) this.dialog.close('done');
  }

  // --- The signed-in user's methods ---

  /** Changing a method needs a recent sign-in: to the sign-in view, and back to this view after. */
  private signInAgain(): void {
    this.reauthThen = isChangeView(this.view) ? this.view : undefined;
    this.goTo('signin');
  }

  /** To the list of methods, loaded anew, with what changed as the notice. */
  private backToMethods(notice?: 'added' | 'removed' | 'passwordChanged' | 'codesReplaced' | 'appReplaced' | 'saved'): void {
    this.fromMethods = false;
    this.appAction = undefined;
    this.goTo('methods');
    if (notice) this.notice = (strings) => strings.methodsView[notice];
    void this.loadMethods();
  }

  /** Loads the user's methods into the list, and their sessions into theirs. */
  private async loadMethods(): Promise<void> {
    const [result] = await Promise.all([Madauth.methods.list(), this.loadSessions()]);
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.methodList = result.methods;
    this.secondFactors = result.secondFactors;
    this.preferredFactor = result.preferredSecondFactor;
  }

  /** Loads the user's sessions; a server without them (before madAuth 0.7.5) shows no section. */
  private async loadSessions(): Promise<void> {
    const result = await Madauth.sessions.list();
    this.sessionList = result.isSuccess ? result.sessions : [];
  }

  /** A date with its time, as the user's language writes it, e.g. "3 Oct 2026, 14:05". */
  private dateTime(ms: number): string {
    return new Date(ms).toLocaleString(currentLocale(), { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' });
  }

  /** The sessions at the bottom of the methods view: the current one marked, the others each with a button that ends it. */
  private renderSessions() {
    const list = this.sessionList;
    if (!list?.length) return null;
    const v = this.strings.methodsView.sessions;
    const others = list.filter((session) => !session.current);
    return html`
      <section class="sessions">
        <h3>${v.heading}</h3>
        <p class="hint">${v.lead}</p>
        <ul class="method-list">
          ${list.map((session) => {
            const device = v.device(session.browser, session.os);
            const details = [session.current ? v.current : undefined, session.ip ?? undefined, v.lastActive(this.dateTime(session.lastActiveAt))].filter(Boolean);
            return html`
              <li class="method session" part="session" data-session=${session.id} ?data-current=${session.current}>
                <span class="method-text">
                  <span class="label">${device}</span>
                  <span class="hint">${details.join(' · ')}</span>
                </span>
                ${session.current
                  ? null
                  : html`<button class="link" part="link" type="button" data-action="end-session" aria-label=${v.endLabel(device)} ?disabled=${this.busy}
                      @click=${() => this.onEndSession(session)}>${v.end}</button>`}
              </li>
            `;
          })}
        </ul>
        ${others.length > 1
          ? html`<p class="links">
              <button class="link" part="link" type="button" data-action="end-other-sessions" ?disabled=${this.busy} @click=${() => this.onEndOtherSessions()}>${v.endOthers}</button>
            </p>`
          : null}
      </section>
    `;
  }

  private async onEndSession(session: SessionInfo): Promise<void> {
    const result = await this.run(() => Madauth.sessions.end(session.id));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      this.sessionError = true;
      if (result.error.code === 'session_not_found') void this.loadSessions();
      return;
    }
    this.notice = (strings) => strings.methodsView.sessions.ended;
    void this.loadSessions();
  }

  private async onEndOtherSessions(): Promise<void> {
    const result = await this.run(() => Madauth.sessions.endOthers());
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      this.sessionError = true;
      return;
    }
    const { ended } = result;
    this.notice = (strings) => strings.methodsView.sessions.othersEnded(ended);
    void this.loadSessions();
  }

  /** The second factors the user has, when there is a choice: which one a sign-in asks for first. */
  private renderPreferredFactor() {
    const factors = this.secondFactors ?? [];
    if (factors.length < 2) return null;
    const v = this.strings.methodsView;
    // Without a preference, the first in the usual order is the one asked for: it is what the select shows. The
    // options are reused when the order changes, and the user's choice is in the DOM: `live` sets each anew.
    const current = this.preferredFactor ?? factors[0];
    return html`
      <div class="field preferred-factor">
        <label for="preferred-factor">${v.askFirst}</label>
        <select part="input" id="preferred-factor" name="preferredFactor" ?disabled=${this.busy} @change=${this.onPreferredFactor}>
          ${factors.map((factor) => html`<option value=${factor} .selected=${live(factor === current)}>${v.factors[factor]}</option>`)}
        </select>
        <p class="hint">${v.askFirstHint}</p>
      </div>
    `;
  }

  private async onPreferredFactor(e: Event): Promise<void> {
    const factor = (e.target as HTMLSelectElement).value as SecondFactor;
    const result = await this.run(() => Madauth.secondFactor.setPreferred(factor));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      // The select shows what is stored again.
      void this.loadMethods();
      return;
    }
    this.backToMethods('saved');
  }

  /** A date as the user's language writes it, e.g. "3 Oct 2026". */
  private date(ms: number): string {
    return new Date(ms).toLocaleDateString(currentLocale(), { day: 'numeric', month: 'short', year: 'numeric' });
  }

  private renderMethods() {
    const s = this.strings;
    const v = s.methodsView;
    const list = this.methodList;
    const has = (method: LoginMethodId) => !!list?.some((m) => m.method === method);
    // The last method that signs the user in can't go (the server refuses it): no button for it.
    const signsIn = list?.filter((m) => m.signIn) ?? [];
    const lastWayIn = (m: SignInMethodInfo) => m.signIn && signsIn.length === 1;
    // The providers the user can connect, each with its button.
    const connectable = ['google', 'github', ...providerMethods()].filter((method) => providerFor(method)?.renderButton && !has(method));
    const labelOf = (method: LoginMethodId) => (isBuiltInMethodId(method) ? v.labels[method] : nameOfMethod(method, s));
    const address = Madauth.currentUser?.email;
    return html`
      <p class="lead">${v.lead}</p>
      ${address
        ? html`
            <ul class="method-list address">
              <li class="method" data-address>
                ${rowIcons['email-link'] ?? null}
                <span class="method-text">
                  <span class="label">${v.address}</span>
                  <span class="hint">${address}</span>
                </span>
                ${Madauth.email.changeable
                  ? html`<button class="link" part="link" type="button" data-action="change-email" aria-label=${v.changeAddressLabel} ?disabled=${this.busy}
                      @click=${() => this.goTo('change-email')}>${v.change}</button>`
                  : null}
              </li>
            </ul>
          `
        : null}
      ${list
        ? html`
            <ul class="method-list">
              ${list.map((m) => {
                const label = m.method === 'passkey' && m.name ? m.name : labelOf(m.method);
                const details = [
                  m.method === 'passkey' ? v.labels.passkey : m.email,
                  m.method === 'passkey' ? (m.lastUsedAt ? v.lastUsed(this.date(m.lastUsedAt)) : v.neverUsed) : undefined,
                  m.signIn ? undefined : v.secondFactorOnly,
                ].filter(Boolean);
                return html`
                  <li class="method" data-method=${m.method}>
                    ${rowIcons[m.method] ?? (isBuiltInMethodId(m.method) ? null : signInIcon)}
                    <span class="method-text">
                      <span class="label">${label}</span>
                      ${details.length ? html`<span class="hint">${details.join(' · ')}</span>` : null}
                    </span>
                    ${m.method === 'authenticator' && Madauth.authenticator.policy
                      ? html`<button class="link" part="link" type="button" data-action="manage-app" aria-label=${v.manageLabel(label)} ?disabled=${this.busy}
                          @click=${() => this.openAppManage()}>${v.manage}</button>`
                      : null}
                    ${m.method === 'password' && providerFor('password') && Madauth.password.policy
                      ? html`<button class="link" part="link" type="button" data-action="change-password" ?disabled=${this.busy}
                          @click=${() => this.goTo('change-password')}>${v.change}</button>`
                      : null}
                    ${m.removable && !lastWayIn(m)
                      ? html`<button class="link" part="link" type="button" data-action="remove" aria-label=${v.removeLabel(label)} ?disabled=${this.busy}
                          @click=${() => this.onRemove(m)}>${v.remove}</button>`
                      : null}
                  </li>
                `;
              })}
            </ul>
            ${this.renderPreferredFactor()}
          `
        : html`<p class="hint" role="status">${v.loading}</p>`}
      ${list
        ? html`
            <section class="others">
              <h3>${v.add}</h3>
              <ul>
                ${Madauth.passkey.available
                  ? html`<li>${this.addRow('passkey', v.addPasskey, () => {
                      this.fromMethods = true;
                      this.goTo('passkey-setup');
                    })}</li>`
                  : null}
                ${providerFor('password') && Madauth.password.policy && !has('password')
                  ? html`<li>${this.addRow('password', v.addPassword, () => this.goTo('add-password'))}</li>`
                  : null}
                ${providerFor('email-link') && Madauth.emailLink.policy && !has('email-link')
                  ? html`<li>${this.addRow('email-link', v.addEmailLink, () => this.onAddEmailLink())}</li>`
                  : null}
                ${Madauth.authenticator.policy && !has('authenticator')
                  ? html`<li>${this.addRow('authenticator', v.addApp, () => {
                      this.fromMethods = true;
                      this.setupForSignIn = false;
                      this.goTo('authenticator-setup');
                      void this.startSetup();
                    })}</li>`
                  : null}
              </ul>
              ${connectable.length
                ? html`<div class="buttons">
                    ${connectable.map((m) => html`<div class="button-slot ${m}-slot" data-button=${m} data-purpose="link" title=${s.connect(nameOfMethod(m, s))}></div>`)}
                  </div>`
                : null}
            </section>
            ${this.renderSessions()}
          `
        : null}
      <p class="links">
        <button class="link" part="link" type="button" data-action="done" @click=${() => this.dialog.close()}>${v.done}</button>
      </p>
    `;
  }

  /** A row of the "Add a sign-in method" list. */
  private addRow(method: LoginMethodId, label: string, onClick: () => void) {
    return html`
      <button part="method" class="row" type="button" data-add=${method} ?disabled=${this.busy} @click=${onClick}>
        ${rowIcons[method] ?? null}
        <span class="label">${label}</span>
        ${chevronIcon}
      </button>
    `;
  }

  private async onRemove(m: SignInMethodInfo): Promise<void> {
    const result = await this.run(() => Madauth.methods.remove(m.id));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, m.method);
      return;
    }
    this.backToMethods('removed');
  }

  private async onAddEmailLink(): Promise<void> {
    const result = await this.run(() => Madauth.emailLink.add());
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'email-link');
      return;
    }
    this.backToMethods('added');
  }

  /** A provider's button that links (Google, GitHub) reported back. */
  private onLinked(result: Result<{ user: MadauthUser }>): void {
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.backToMethods('added');
  }

  /** The app's view, with how many recovery codes are left, loaded anew. */
  private openAppManage(): void {
    this.appStatus = undefined;
    this.appAction = undefined;
    this.goTo('authenticator-manage');
    void this.loadAppStatus();
  }

  private async loadAppStatus(): Promise<void> {
    const result = await Madauth.authenticator.status();
    // The user moved on meanwhile: the answer is for a view that is gone.
    if (this.view !== 'authenticator-manage') return;
    if (!result.isSuccess) {
      this.appStatus = null;
      this.showError(result.error, 'authenticator');
      return;
    }
    this.appStatus = { recoveryCodesLeft: result.recoveryCodesLeft };
  }

  /** The signed-in user's app: the recovery codes left, and what they can do with it. Each action asks for a code first. */
  private renderAppManage() {
    const s = this.strings;
    const v = s.appManage;
    const status = this.appStatus;
    const left = status?.recoveryCodesLeft;
    const actions: AppAction[] = ['codes', 'replace', 'remove'];
    return html`
      <p class="lead">${v.lead}</p>
      ${status === undefined
        ? html`<p class="hint" role="status">${s.methodsView.loading}</p>`
        : left === undefined
          ? null
          : left <= FEW_RECOVERY_CODES
            ? html`<p class="notice" part="warning" data-codes-left=${left}>${infoIcon}<span>${v.fewCodesLeft(left)}</span></p>`
            : html`<p class="hint" data-codes-left=${left}>${v.codesLeft(left)}</p>`}
      <ul class="app-actions">
        ${actions.map(
          (action) => html`
            <li>
              <button part="method" class="row" type="button" data-action=${`app-${action}`} ?disabled=${this.busy} @click=${() => this.startAppAction(action)}>
                <span class="label">${v.actions[action]}</span>
                ${chevronIcon}
              </button>
            </li>
          `,
        )}
      </ul>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.back}</button>
      </p>
    `;
  }

  private startAppAction(action: AppAction): void {
    this.appAction = action;
    this.useRecovery = false;
    this.goTo('authenticator-confirm');
  }

  /** The code that an action on the app takes: from the app, or a recovery code. */
  private renderAppConfirm() {
    const s = this.strings;
    const action = this.appAction ?? 'codes';
    return html`
      <p class="lead">${s.appManage.confirmLead[action]}</p>
      ${this.codeForm('authenticator-confirm', this.onAppAction, s.appManage.actions[action])}
      <p class="links">
        ${this.toggleRecoveryLink()}
        <button class="link" part="link" type="button" data-action="back-to-app" @click=${() => this.openAppManage()}>${s.back}</button>
      </p>
    `;
  }

  private async onAppAction(e: Event): Promise<void> {
    const options = this.codeOptions(this.fields(e));
    const action = this.appAction ?? 'codes';
    if (action === 'replace') {
      // The setup takes the current app's code and goes on to the new key; its end comes back to the methods.
      this.fromMethods = true;
      this.setupForSignIn = false;
      return this.startSetup(options);
    }
    if (action === 'codes') {
      const result = await this.run(() => Madauth.authenticator.newRecoveryCodes(options));
      if (!result) return;
      if (!result.isSuccess) {
        this.showError(result.error, 'authenticator');
        return;
      }
      this.fromMethods = true;
      this.setupUser = undefined;
      this.recoveryCodes = result.recoveryCodes;
      this.goTo('authenticator-codes');
      return;
    }
    const result = await this.run(() => Madauth.authenticator.remove(options));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'authenticator');
      return;
    }
    this.backToMethods('removed');
  }

  /** A password for the signed-in user. */
  private renderAddPassword() {
    const s = this.strings;
    return html`
      <p class="lead">${s.addPassword.lead}</p>
      <form part="form" class="add-password" @submit=${this.onAddPassword}>
        <input type="email" name="username" autocomplete="username" .value=${Madauth.currentUser?.email ?? ''} hidden />
        ${this.passwordField('new-password', s.password)}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.setPassword}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onAddPassword(e: Event): Promise<void> {
    const { password = '' } = this.fields(e);
    const result = await this.run(() => Madauth.password.add({ password }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'password');
      return;
    }
    this.backToMethods('added');
  }

  /** A new password for the signed-in user, with the current one. */
  private renderChangePassword() {
    const s = this.strings;
    return html`
      <p class="lead">${s.changePassword.lead}</p>
      <form part="form" class="change-password" @submit=${this.onChangePassword}>
        <input type="email" name="username" autocomplete="username" .value=${Madauth.currentUser?.email ?? ''} hidden />
        ${this.passwordField('password', s.changePassword.current, 'current')}
        ${this.passwordField('new-password', s.newPassword)}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.changePassword.submit}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onChangePassword(e: Event): Promise<void> {
    const { current = '', password = '' } = this.fields(e);
    const result = await this.run(() => Madauth.password.change({ current, password }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'password');
      return;
    }
    this.backToMethods('passwordChanged');
  }

  /** A new address for the signed-in user: a link and a code go to it. */
  private renderChangeEmail() {
    const s = this.strings;
    return html`
      <p class="lead">${s.changeEmail.lead}</p>
      <form part="form" class="change-email" @submit=${this.onChangeEmail}>
        <div class="field">
          <label for="new-email">${s.changeEmail.newEmail}</label>
          <!-- Not "email": that field's value is the address a sign-in (again) starts with, see goTo. -->
          <input part="input" id="new-email" name="newEmail" type="email" autocomplete="email" .value=${this.newEmail} />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.changeEmail.send}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onChangeEmail(e: Event): Promise<void> {
    const { newEmail = '' } = this.fields(e);
    this.newEmail = newEmail.trim();
    const result = await this.run(() => Madauth.email.change({ email: this.newEmail }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.goTo('change-email-code');
  }

  /** The code sent to the new address; the link in the same e-mail makes the change as well. */
  private renderChangeEmailCode() {
    const s = this.strings;
    const lead = s.changeEmail.codeLead;
    return html`
      <p class="lead">${lead.before}<strong>${this.newEmail}</strong>${lead.after}</p>
      <form part="form" class="code" @submit=${this.onChangeEmailCode}>
        <div class="field">
          <label for="code">${s.code}</label>
          <input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.changeEmail.confirm}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-methods" @click=${() => this.backToMethods()}>${s.cancel}</button>
      </p>
    `;
  }

  private async onChangeEmailCode(e: Event): Promise<void> {
    const { code = '' } = this.fields(e);
    const result = await this.run(() => Madauth.email.confirmChange({ code }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    const { email } = result;
    this.newEmail = '';
    this.backToMethods();
    this.notice = (strings) => strings.changeEmail.changed(email);
  }

  // --- The signed-in user's API keys ---

  /** Loads the user's API keys into the list. */
  private async loadApiKeys(): Promise<void> {
    const result = await Madauth.apiKeys.list();
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.apiKeyList = result.apiKeys;
  }

  /** To the list of API keys, loaded anew, with what changed as the notice. */
  private backToApiKeys(notice?: 'revoked'): void {
    this.newApiKey = undefined;
    this.goTo('api-keys');
    if (notice) this.notice = (strings) => strings.apiKeysView[notice];
    void this.loadApiKeys();
  }

  /** The form of a new key, with the scopes the user may give it. */
  private async startApiKeyCreate(): Promise<void> {
    this.apiKeyScopes = undefined;
    this.chosenScopes = 0;
    this.goTo('api-key-create');
    const result = await Madauth.apiKeys.scopes();
    if (!result.isSuccess) {
      // Back to the list, which can start again.
      this.backToApiKeys();
      this.showError(result.error);
      return;
    }
    this.apiKeyScopes = result.scopes.filter((scope) => scope.allowed);
  }

  // --- A device's sign-in: the code, who asks, the decision ---

  /** To the code's form after the sign-in; with a code given, straight on to the lookup. */
  private async startDevice(): Promise<void> {
    this.goTo('device-code');
    if (this.deviceCode) await this.lookupDevice(this.deviceCode);
  }

  private renderDeviceCode() {
    const v = this.strings.deviceView;
    return html`
      <p class="lead">${v.lead}</p>
      <form part="form" class="device-code" @submit=${this.onDeviceCode}>
        <div class="field">
          <label for="device-code">${v.code}</label>
          <input part="input" id="device-code" name="code" type="text" inputmode="text" autocomplete="off" autocapitalize="characters" spellcheck="false" required .value=${this.deviceCode} />
          <p class="hint">${v.codeHint}</p>
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${v.continue}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${this.strings.cancel}</button>
      </p>
    `;
  }

  private async onDeviceCode(e: Event): Promise<void> {
    const { code = '' } = this.fields(e);
    await this.lookupDevice(code.trim());
  }

  /** What the device with this code asks for, then the decision. */
  private async lookupDevice(code: string): Promise<void> {
    const result = await this.run(() => Madauth.device.lookup(code));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.deviceRequest = result;
    this.deviceCode = result.code;
    this.goTo('device-approve');
  }

  private renderDeviceApprove() {
    const v = this.strings.deviceView;
    const request = this.deviceRequest;
    if (!request) return this.renderDeviceCode();
    return html`
      <p class="lead">${v.approveLead(request.client.name)}</p>
      <p class="device-code-shown">${v.codeShown(request.code)}</p>
      <p class="hint">${v.warning}</p>
      <button part="method" class="submit" type="button" data-action="approve" ?disabled=${this.busy} @click=${() => this.decideDevice('approved')}>
        <span class="label">${v.approve}</span>
      </button>
      <p class="links">
        <button class="link" part="link" type="button" data-action="deny" ?disabled=${this.busy} @click=${() => this.decideDevice('denied')}>${v.deny}</button>
      </p>
    `;
  }

  private async decideDevice(decision: 'approved' | 'denied'): Promise<void> {
    const request = this.deviceRequest;
    if (!request) return;
    const result = await this.run(() => (decision === 'approved' ? Madauth.device.approve(request.code) : Madauth.device.deny(request.code)));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.deviceDecision = decision;
    const detail: DeviceDecidedDetail = { approved: decision === 'approved', client: request.client };
    this.dispatchEvent(new CustomEvent('madauth-device-decided', { detail, bubbles: true, composed: true }));
    this.goTo('device-done');
  }

  private renderDeviceDone() {
    const v = this.strings.deviceView;
    return html`
      <p class="lead" role="status">${this.deviceDecision === 'approved' ? v.approved : v.denied}</p>
      <p class="links">
        <button class="link" part="link" type="button" data-action="done" @click=${() => this.close()}>${v.done}</button>
      </p>
    `;
  }

  // --- A chat app's request: who asks, what for, the answer ---

  /** Back to the request after a sign-in: looked up again, since the answer goes with the user signed in now. */
  private async startConsent(): Promise<void> {
    this.goTo('consent');
    await this.lookupConsent();
  }

  private async lookupConsent(): Promise<void> {
    const result = await this.run(() => Madauth.consent.lookup(this.consentId));
    if (!result) return;
    if (!result.isSuccess) {
      this.consentRequest = undefined;
      this.showError(result.error);
      return;
    }
    this.consentRequest = result;
  }

  private renderConsent() {
    const v = this.strings.consentView;
    const request = this.consentRequest;
    if (!request) {
      return html`
        <p class="links">
          <button class="link" part="link" type="button" data-action="cancel" @click=${() => this.dialog.close()}>${this.strings.cancel}</button>
        </p>
      `;
    }
    // The name comes from the chat app's own document: the host its client ID is on goes with it.
    return html`
      <p class="lead">${v.lead(request.client.name, request.client.host)}</p>
      <ul class="consent-scopes" part="list">
        ${request.scopes.map((scope) => html`<li>${scope.description}</li>`)}
      </ul>
      <p class="hint">${v.warning}</p>
      <button part="method" class="submit" type="button" data-action="allow" ?disabled=${this.busy} @click=${() => this.decideConsent(true)}>
        <span class="label">${v.allow}</span>
      </button>
      <p class="links">
        <button class="link" part="link" type="button" data-action="deny" ?disabled=${this.busy} @click=${() => this.decideConsent(false)}>${v.deny}</button>
      </p>
    `;
  }

  private async decideConsent(approved: boolean): Promise<void> {
    const request = this.consentRequest;
    if (!request) return;
    const result = await this.run(() => (approved ? Madauth.consent.approve(request.id) : Madauth.consent.deny(request.id)));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    const { id, name, host } = request.client;
    const detail: ConsentDecidedDetail = { approved, client: { id, name, host }, redirectTo: result.redirectTo };
    this.dispatchEvent(new CustomEvent('madauth-consent-decided', { detail, bubbles: true, composed: true }));
    this.goTo('consent-done');
    // On to the authorization, which gives the chat app its code, or back to the chat app with its refusal.
    location.assign(result.redirectTo);
  }

  private renderConsentDone() {
    return html`<p class="lead" role="status">${this.strings.consentView.returning(this.consentRequest?.client.name ?? '')}</p>`;
  }

  private renderApiKeys() {
    const v = this.strings.apiKeysView;
    const list = this.apiKeyList;
    return html`
      <p class="lead">${v.lead}</p>
      ${!list
        ? html`<p class="hint" role="status">${v.loading}</p>`
        : list.length
          ? html`<ul class="method-list">${list.map((key) => this.apiKeyRow(key))}</ul>`
          : html`<p class="hint">${v.empty}</p>`}
      ${list
        ? html`<ul>
            <li>
              <button part="method" class="row" type="button" data-action="create-api-key" ?disabled=${this.busy} @click=${() => this.startApiKeyCreate()}>
                <span class="label">${v.create}</span>
                ${chevronIcon}
              </button>
            </li>
          </ul>`
        : null}
      <p class="links">
        <button class="link" part="link" type="button" data-action="done" @click=${() => this.dialog.close()}>${v.done}</button>
      </p>
    `;
  }

  /** A key of the list: its name, scopes and dates, and a button that revokes it. */
  private apiKeyRow(key: ApiKeyInfo) {
    const v = this.strings.apiKeysView;
    const expired = key.expiresAt !== null && key.expiresAt <= Date.now();
    const details = [
      key.scopes.join(', '),
      key.lastUsedAt ? v.lastUsed(this.date(key.lastUsedAt)) : v.neverUsed,
      key.expiresAt === null ? v.noExpiry : expired ? v.expired(this.date(key.expiresAt)) : v.expires(this.date(key.expiresAt)),
    ];
    return html`
      <li class="method key-row" data-key=${key.id}>
        <span class="method-text">
          <span class="label">${key.name}</span>
          <span class="hint">${details.join(' · ')}</span>
        </span>
        <button class="link" part="link" type="button" data-action="revoke" aria-label=${v.revokeLabel(key.name)} ?disabled=${this.busy}
          @click=${() => this.onApiKeyRevoke(key)}>${v.revoke}</button>
      </li>
    `;
  }

  private async onApiKeyRevoke(key: ApiKeyInfo): Promise<void> {
    const result = await this.run(() => Madauth.apiKeys.revoke(key.id));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.backToApiKeys('revoked');
  }

  /** A new key: its name, the scopes the user may give it, and when it expires. */
  private renderApiKeyCreate() {
    const s = this.strings;
    const c = s.apiKeyCreate;
    const scopes = this.apiKeyScopes;
    const back = html`<p class="links">
      <button class="link" part="link" type="button" data-action="back-to-api-keys" @click=${() => this.backToApiKeys()}>${s.cancel}</button>
    </p>`;
    if (!scopes) return html`<p class="hint" role="status">${s.apiKeysView.loading}</p>${back}`;
    if (!scopes.length) return html`<p class="lead">${c.noScopes}</p>${back}`;
    return html`
      <form part="form" class="api-key-create" @submit=${this.onApiKeyCreate}>
        <div class="field">
          <label for="api-key-name">${c.name}</label>
          <input part="input" id="api-key-name" name="name" type="text" autocomplete="off" maxlength="64" required />
          <p class="hint">${c.nameHint}</p>
        </div>
        <fieldset class="scopes">
          <legend>${c.scopes}</legend>
          ${scopes.map(
            (scope) => html`
              <label class="scope">
                <input type="checkbox" name="scope" value=${scope.name} @change=${this.onScopeToggle} />
                <span class="method-text">
                  <span>${scope.description}</span>
                  <code class="hint">${scope.name}</code>
                </span>
              </label>
            `,
          )}
        </fieldset>
        <div class="field">
          <label for="api-key-expires">${c.expires}</label>
          <select part="input" id="api-key-expires" name="expires">
            ${API_KEY_LIFETIMES.map((days) => html`<option value=${days ?? ''}>${days === null ? c.never : c.inDays(days)}</option>`)}
          </select>
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy || this.chosenScopes === 0}>
          <span class="label">${c.create}</span>
        </button>
      </form>
      ${back}
    `;
  }

  private onScopeToggle(e: Event): void {
    const form = (e.target as HTMLInputElement).form;
    this.chosenScopes = form ? new FormData(form).getAll('scope').length : 0;
  }

  private async onApiKeyCreate(e: Event): Promise<void> {
    e.preventDefault();
    const data = new FormData(e.target as HTMLFormElement);
    const days = Number(data.get('expires'));
    const options = {
      name: String(data.get('name') ?? '').trim(),
      scopes: data.getAll('scope').map(String),
      ...(days ? { expiresAt: Date.now() + days * DAY_MS } : {}),
    };
    const result = await this.run(() => Madauth.apiKeys.create(options));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.newApiKey = result.key;
    this.goTo('api-key-created');
  }

  /** The new key, shown this once to copy. */
  private renderApiKeyCreated() {
    const s = this.strings.apiKeyCreated;
    return html`
      <p class="lead">${s.lead}</p>
      <code part="api-key" class="api-key">${this.newApiKey}</code>
      <button part="method" class="submit" type="button" data-action="copy-api-key" @click=${() => this.copyApiKey()}>
        <span class="label">${s.copy}</span>
      </button>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-api-keys" @click=${() => this.backToApiKeys()}>${s.done}</button>
      </p>
    `;
  }

  private async copyApiKey(): Promise<void> {
    await this.copy(this.newApiKey ?? '', '.api-key', (strings) => strings.apiKeyCreated);
  }

  /**
   * Copies `text`, and says so. Where the page may not use the clipboard (e.g. in a frame), the element
   * `selector` that shows it is selected for the user to copy.
   */
  private async copy(text: string, selector: string, texts: (strings: Strings) => { copied: string; copyByHand: string }): Promise<void> {
    const copied = await navigator.clipboard?.writeText(text).then(
      () => true,
      () => false,
    );
    if (copied) {
      this.notice = (strings) => texts(strings).copied;
      return;
    }
    const shown = this.renderRoot.querySelector(selector);
    if (shown) getSelection()?.selectAllChildren(shown);
    this.notice = (strings) => texts(strings).copyByHand;
  }

  // --- The admin dialog: the server's sign-in providers ---

  /** Loads the providers and the settings, for each provider's state. */
  private async loadAdmin(): Promise<void> {
    const [listed, settings] = await Promise.all([Madauth.admin.listProviders(), Madauth.admin.getSettings()]);
    if (!listed.isSuccess) {
      this.showError(listed.error);
      return;
    }
    if (!settings.isSuccess) {
      this.showError(settings.error);
      return;
    }
    this.adminProviders = listed.providers;
    this.callbackBase = listed.callbackBase ?? this.callbackBase;
    this.adminSettings = settings.methods;
  }

  /** To the list of providers, loaded anew, with what changed as the notice. */
  private backToAdmin(notice?: 'added' | 'saved' | 'removed'): void {
    this.providerForm = undefined;
    this.removal = undefined;
    this.goTo('admin-providers');
    if (notice) this.notice = (strings) => strings.adminView[notice];
    void this.loadAdmin();
  }

  private renderAdminProviders() {
    const v = this.strings.adminView;
    const list = this.adminProviders;
    return html`
      <p class="lead">${v.lead}</p>
      ${!list
        ? html`<p class="hint" role="status">${v.loading}</p>`
        : list.length
          ? html`<ul class="providers">${list.map((provider) => html`<li>${this.providerRow(provider)}</li>`)}</ul>`
          : html`<p class="hint">${v.empty}</p>`}
      ${list
        ? html`<ul>
            <li>
              <button part="method" class="row" type="button" data-action="add-provider" ?disabled=${this.busy} @click=${() => this.goTo('admin-add')}>
                <span class="label">${v.add}</span>
                ${chevronIcon}
              </button>
            </li>
          </ul>`
        : null}
      <p class="links">
        <button class="link" part="link" type="button" data-action="done" @click=${() => this.dialog.close()}>${v.done}</button>
      </p>
    `;
  }

  /** A provider of the list: its name, kind, id and state; it opens its form. */
  private providerRow(provider: ProviderInfo) {
    const v = this.strings.adminView;
    const setting = this.adminSettings?.[provider.id];
    const state = setting ? (setting.enabled ? v.on(v.policies[setting.secondFactor]) : v.off) : undefined;
    const details = [provider.kind === 'oidc' ? `${v.kinds[provider.preset ?? 'oidc']} · ${provider.id}` : v.kinds[provider.kind], state].filter(Boolean);
    return html`
      <button part="method" class="row detailed" type="button" data-provider=${provider.id} ?disabled=${this.busy} @click=${() => this.editProvider(provider)}>
        <span class="method-text">
          <span class="label">${provider.name}</span>
          <span class="hint">${details.join(' · ')}</span>
        </span>
        ${chevronIcon}
      </button>
    `;
  }

  /**
   * Which kind of provider to add: Google, GitHub, Microsoft, Apple, Facebook and X once each, OpenID Connect
   * providers as many as needed, of a preset (GitLab, LinkedIn, Slack) or not.
   */
  private renderAdminAdd() {
    const s = this.strings;
    const v = s.adminView;
    const has = (kind: ProviderKind) => !!this.adminProviders?.some((provider) => provider.id === kind);
    const choices: ProviderChoice[] = ['google', 'github', 'microsoft', 'apple', 'facebook', 'x', ...PRESETS, 'oidc'];
    const kinds = choices.filter((kind) => kind === 'oidc' || isPreset(kind) || !has(kind));
    return html`
      <p class="lead">${v.chooseKind}</p>
      <ul>
        ${kinds.map(
          (kind) => html`
            <li>
              <button part="method" class="row detailed" type="button" data-kind=${kind} @click=${() => this.newProvider(kind)}>
                <span class="method-text">
                  <span class="label">${v.kinds[kind]}</span>
                  <span class="hint">${v.kindHints[kind]}</span>
                </span>
                ${chevronIcon}
              </button>
            </li>
          `,
        )}
      </ul>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-providers" @click=${() => this.backToAdmin()}>${s.cancel}</button>
      </p>
    `;
  }

  private newProvider(choice: ProviderChoice): void {
    // A preset's form starts with its id and, for GitLab, gitlab.com's issuer; both can be changed for a second
    // instance. A preset's id already taken (a second GitLab) is left for the admin to give.
    const taken = (id: string) => !!this.adminProviders?.some((provider) => provider.id === id);
    this.providerForm = isPreset(choice)
      ? { kind: 'oidc', preset: choice, draft: { ...EMPTY_DRAFT, id: taken(choice) ? '' : choice, issuer: choice === 'gitlab' ? GITLAB_ISSUER : '' } }
      : { kind: choice, draft: EMPTY_DRAFT };
    this.goTo('admin-provider');
  }

  private editProvider(provider: ProviderInfo): void {
    const setting = this.adminSettings?.[provider.id];
    const on = !!setting?.enabled;
    this.providerForm = {
      kind: provider.kind,
      ...(provider.preset ? { preset: provider.preset } : {}),
      provider,
      draft: {
        ...EMPTY_DRAFT,
        id: provider.id,
        name: provider.name,
        issuer: provider.issuer ?? '',
        clientId: provider.clientId,
        scopes: (provider.scopes ?? []).join(' '),
        trustEmail: !!provider.trustEmail,
        ...tenantChoiceOf(provider.tenant),
        teamId: provider.teamId ?? '',
        keyId: provider.keyId ?? '',
        bundleIds: (provider.bundleIds ?? []).join(' '),
        on,
        secondFactor: on ? setting!.secondFactor : 'none',
      },
    };
    this.goTo('admin-provider');
  }

  /**
   * A provider's form: for a new one, what its kind needs (an OpenID Connect provider's id and issuer, which
   * can't change later) and the callback URL to register; for one being changed, what can change. Both with
   * whether it is on, and its policy for a second factor.
   */
  private renderProviderForm() {
    const form = this.providerForm;
    if (!form) return nothing;
    const s = this.strings;
    const v = s.adminView;
    const d = form.draft;
    const editing = !!form.provider;
    const oidc = form.kind === 'oidc';
    const preset = form.preset;
    /** What the form calls the provider: its preset's or its kind's name. */
    const kindName = v.kinds[preset ?? form.kind];
    // A preset knows the name and the issuer; only GitLab's issuer is asked for (a self-hosted instance).
    const nameRequired = oidc && !preset;
    const asksIssuer = oidc && (!preset || preset === 'gitlab');
    const id = oidc ? d.id.trim() : form.kind;
    const callbackUrl = form.provider?.callbackUrl ?? (this.callbackBase ? `${this.callbackBase}${id || '<id>'}/callback` : undefined);
    // A new GitHub or OpenID Connect provider needs its secret: they only have the server's code exchange.
    const secretRequired = !editing && form.kind !== 'google';
    const apple = form.kind === 'apple';
    const secretHint = apple ? (editing ? `${v.appleKeyHint} ${v.secretKept}` : v.appleKeyHint) : editing ? v.secretKept : form.kind === 'google' ? v.googleSecret : undefined;
    return html`
      <form part="form" class="provider-form" @input=${this.onProviderInput} @change=${this.onProviderInput} @submit=${this.onProviderSave}>
        ${oidc && !editing
          ? html`<div class="field">
              <label for="provider-id">${v.id}</label>
              <input part="input" id="provider-id" name="id" type="text" autocomplete="off" spellcheck="false" required
                pattern="[a-z][a-z0-9\\-]{1,31}" maxlength="32" .value=${d.id} />
              <p class="hint">${v.idHint}</p>
            </div>`
          : null}
        ${callbackUrl
          ? html`<div class="field">
              <span class="field-label" id="callback-url-label">${v.callbackUrl}</span>
              <code part="callback-url" class="api-key callback-url" role="group" aria-labelledby="callback-url-label">${callbackUrl}</code>
              <p class="hint">
                ${v.callbackHint}
                <button class="link" part="link" type="button" data-action="copy-callback-url" ?disabled=${oidc && !id}
                  @click=${() => this.copy(callbackUrl, '.callback-url', (strings) => strings.adminView)}>${v.copy}</button>
              </p>
            </div>`
          : null}
        <div class="field">
          <label for="provider-name">${v.name} ${nameRequired ? null : html`<span class="optional">${s.optional}</span>`}</label>
          <input part="input" id="provider-name" name="name" type="text" autocomplete="off" maxlength="64" ?required=${nameRequired}
            placeholder=${nameRequired ? '' : kindName} .value=${d.name} />
          <p class="hint">${v.nameHint}</p>
        </div>
        ${asksIssuer || (oidc && editing)
          ? editing
            ? html`<div class="field">
                <span class="field-label" id="issuer-label">${v.issuer}</span>
                <code class="api-key issuer" role="group" aria-labelledby="issuer-label">${d.issuer}</code>
              </div>`
            : html`<div class="field">
                <label for="provider-issuer">${v.issuer}</label>
                <input part="input" id="provider-issuer" name="issuer" type="url" autocomplete="off" spellcheck="false" required .value=${d.issuer} />
                <p class="hint">${preset === 'gitlab' ? v.gitlabIssuerHint : v.issuerHint}</p>
              </div>`
          : null}
        <div class="field">
          <label for="provider-client-id">${v.clientId}</label>
          <input part="input" id="provider-client-id" name="clientId" type="text" autocomplete="off" spellcheck="false" required .value=${d.clientId} />
        </div>
        ${apple ? this.renderAppleIds(d) : null}
        <div class="field">
          <label for="provider-client-secret">${apple ? v.appleKey : v.clientSecret} ${secretRequired ? null : html`<span class="optional">${s.optional}</span>`}</label>
          ${apple
            ? html`<textarea part="input" id="provider-client-secret" name="clientSecret" autocomplete="off" spellcheck="false" rows="4"
                ?required=${secretRequired} .value=${d.clientSecret}></textarea>`
            : html`<input part="input" id="provider-client-secret" name="clientSecret" type="password" autocomplete="off" spellcheck="false"
                ?required=${secretRequired} .value=${d.clientSecret} />`}
          ${secretHint ? html`<p class="hint">${secretHint}</p>` : null}
        </div>
        ${form.kind === 'microsoft' ? this.renderTenantFields(d) : null}
        ${apple
          ? html`<div class="field">
              <label for="provider-bundle-ids">${v.bundleIds} <span class="optional">${s.optional}</span></label>
              <input part="input" id="provider-bundle-ids" name="bundleIds" type="text" autocomplete="off" spellcheck="false" .value=${d.bundleIds} />
              <p class="hint">${v.bundleIdsHint}</p>
            </div>`
          : null}
        ${editing && form.kind === 'google' && form.provider!.hasClientSecret
          ? html`<label class="scope"><input type="checkbox" name="removeSecret" .checked=${d.removeSecret} /><span>${v.removeSecret}</span></label>`
          : null}
        ${oidc
          ? html`<div class="field">
                <label for="provider-scopes">${v.scopes} <span class="optional">${s.optional}</span></label>
                <input part="input" id="provider-scopes" name="scopes" type="text" autocomplete="off" spellcheck="false" .value=${d.scopes} />
                <p class="hint">${v.scopesHint}</p>
              </div>
              ${canTrustEmail(preset, d.issuer.trim())
                ? html`<label class="scope">
                    <input type="checkbox" name="trustEmail" .checked=${d.trustEmail} />
                    <span class="method-text"><span>${v.trustEmail}</span><span class="hint">${v.trustEmailHint}</span></span>
                  </label>`
                : null}`
          : null}
        <label class="scope"><input type="checkbox" name="on" .checked=${d.on} /><span>${v.switchOn}</span></label>
        ${d.on
          ? html`<div class="field">
              <label for="provider-second-factor">${v.secondFactor}</label>
              <select part="input" id="provider-second-factor" name="secondFactor" .value=${d.secondFactor}>
                ${(['none', 'optional', 'required'] as const).map((policy) => html`<option value=${policy} ?selected=${policy === d.secondFactor}>${v.policies[policy]}</option>`)}
              </select>
            </div>`
          : null}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${editing ? v.save : v.addHeading(nameRequired ? d.name.trim() || v.kinds.oidc : kindName)}</span>
        </button>
      </form>
      <p class="links">
        ${editing
          ? html`<button class="link" part="link" type="button" data-action="remove-provider" ?disabled=${this.busy}
              @click=${() => this.startRemoval(form.provider!)}>${v.remove}</button>`
          : null}
        <button class="link" part="link" type="button" data-action="back-to-providers" @click=${() => this.backToAdmin()}>${s.cancel}</button>
      </p>
    `;
  }

  /** Apple's Team ID and Key ID, which sign the client secret with the key. */
  private renderAppleIds(d: ProviderDraft) {
    const v = this.strings.adminView;
    return html`
      <div class="field">
        <label for="provider-team-id">${v.teamId}</label>
        <input part="input" id="provider-team-id" name="teamId" type="text" autocomplete="off" spellcheck="false" required pattern="[A-Z0-9]{10}" .value=${d.teamId} />
        <p class="hint">${v.teamIdHint}</p>
      </div>
      <div class="field">
        <label for="provider-key-id">${v.keyId}</label>
        <input part="input" id="provider-key-id" name="keyId" type="text" autocomplete="off" spellcheck="false" required pattern="[A-Z0-9]{10}" .value=${d.keyId} />
        <p class="hint">${v.keyIdHint}</p>
      </div>
    `;
  }

  /** Microsoft's tenant: whose accounts sign in, and for one organization its tenant id. */
  private renderTenantFields(d: ProviderDraft) {
    const v = this.strings.adminView;
    // The options are part of this template, not mapped into it: options added to a select later can take its selection.
    return html`
      <div class="field">
        <label for="provider-tenant">${v.tenant}</label>
        <select part="input" id="provider-tenant" name="tenantChoice" required>
          <option value="" .selected=${!d.tenantChoice} disabled>${v.choose}</option>
          <option value="common" .selected=${d.tenantChoice === 'common'}>${v.tenants.common}</option>
          <option value="organizations" .selected=${d.tenantChoice === 'organizations'}>${v.tenants.organizations}</option>
          <option value="consumers" .selected=${d.tenantChoice === 'consumers'}>${v.tenants.consumers}</option>
          <option value="single" .selected=${d.tenantChoice === 'single'}>${v.tenants.single}</option>
        </select>
      </div>
      ${d.tenantChoice === 'single'
        ? html`<div class="field">
            <label for="provider-tenant-id">${v.tenantId}</label>
            <input part="input" id="provider-tenant-id" name="tenantId" type="text" autocomplete="off" spellcheck="false" required
              pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}" .value=${d.tenantId} />
            <p class="hint">${v.tenantIdHint}</p>
          </div>`
        : null}
    `;
  }

  /** Keeps what is typed into the provider form, so the callback URL follows the id, and a sign-in again doesn't lose it. */
  private onProviderInput(e: Event): void {
    const form = this.providerForm;
    if (!form) return;
    const data = new FormData(e.currentTarget as HTMLFormElement);
    const text = (name: keyof ProviderDraft) => (data.has(name) ? String(data.get(name)) : (form.draft[name] as string));
    this.providerForm = {
      ...form,
      draft: {
        id: text('id'),
        name: text('name'),
        issuer: text('issuer'),
        clientId: text('clientId'),
        clientSecret: text('clientSecret'),
        removeSecret: data.has('removeSecret'),
        scopes: text('scopes'),
        trustEmail: data.has('trustEmail'),
        tenantChoice: text('tenantChoice') as ProviderDraft['tenantChoice'],
        tenantId: text('tenantId'),
        teamId: text('teamId'),
        keyId: text('keyId'),
        bundleIds: text('bundleIds'),
        on: data.has('on'),
        secondFactor: text('secondFactor') as SecondFactorPolicy,
      },
    };
  }

  private async onProviderSave(e: Event): Promise<void> {
    e.preventDefault();
    this.onProviderInput(e);
    const form = this.providerForm;
    if (!form) return;
    const result = await this.run(() => this.saveProvider(form));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.backToAdmin(form.provider ? 'saved' : 'added');
  }

  /** Adds or changes the provider, then switches it on or off as the form says. */
  private async saveProvider(form: ProviderForm): Promise<Result> {
    const saved = form.provider ? await this.changeProvider(form.provider, form.draft) : await Madauth.admin.addProvider(newProviderOf(form.kind, form.draft, form.preset));
    if (!saved.isSuccess) return saved;
    // From now on the form changes it, also when switching it on fails below; the secret is sent once.
    this.providerForm = { ...form, provider: saved.provider, draft: { ...form.draft, clientSecret: '', removeSecret: false } };
    return this.switchProvider(saved.provider.id, form.draft);
  }

  /** Changes what the form changed of `provider`, if anything. */
  private async changeProvider(provider: ProviderInfo, draft: ProviderDraft): Promise<Result<{ provider: ProviderInfo }>> {
    const changes = changesOf(provider, draft);
    return Object.keys(changes).length ? Madauth.admin.updateProvider(provider.id, changes) : { isSuccess: true, provider };
  }

  /**
   * Switches the provider on with the form's policy, or off, if that changed: only its entry of the settings,
   * which the server changes in the stored list, so another admin's change meanwhile stays.
   */
  private async switchProvider(id: string, draft: ProviderDraft): Promise<Result> {
    const current = this.adminSettings?.[id];
    const unchanged = !!current?.enabled === draft.on && (!draft.on || current?.secondFactor === draft.secondFactor);
    if (unchanged) return { isSuccess: true };
    const set = await Madauth.admin.setMethod(id, draft.on ? { allowAsSignInMethod: true, secondFactor: draft.secondFactor } : null);
    if (!set.isSuccess) return set;
    this.adminSettings = set.methods;
    return { isSuccess: true };
  }

  /** Counts the users who sign in with the provider alone, for the confirmation of its removal. */
  private async startRemoval(provider: ProviderInfo): Promise<void> {
    const counted = await this.run(() => Madauth.admin.removeProvider(provider.id, { dryRun: true }));
    if (!counted) return;
    if (!counted.isSuccess) {
      this.showError(counted.error);
      return;
    }
    this.removal = { provider, usersWithoutSignIn: counted.usersWithoutSignIn };
    this.goTo('admin-remove');
  }

  private renderAdminRemove() {
    const removal = this.removal;
    if (!removal) return nothing;
    const s = this.strings;
    const v = s.adminView;
    return html`
      <p class="lead" data-stranded=${removal.usersWithoutSignIn}>${v.stranded(removal.usersWithoutSignIn)}</p>
      <p class="hint">${v.removeLead(removal.provider.kind === 'oidc')}</p>
      <button part="method" class="submit" type="button" data-action="confirm-remove" ?disabled=${this.busy} @click=${() => this.onRemoveProvider(removal.provider)}>
        <span class="label">${v.remove}</span>
      </button>
      <p class="links">
        <button class="link" part="link" type="button" data-action="back-to-provider" @click=${() => this.editProvider(removal.provider)}>${s.cancel}</button>
      </p>
    `;
  }

  private async onRemoveProvider(provider: ProviderInfo): Promise<void> {
    const result = await this.run(() => Madauth.admin.removeProvider(provider.id));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error);
      return;
    }
    this.backToAdmin('removed');
  }

  // --- The e-mail link ---

  /** Asking for the sign-in e-mail: the address, and a button that sends the link and the code. */
  private renderEmailLink() {
    const s = this.strings;
    return html`
      <p class="lead">${s.emailLink.lead}</p>
      <p class="hint">${s.emailLink.codeHint}</p>
      <form part="form" class="email-link" @submit=${this.onEmailLink}>
        ${this.emailField()}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.emailLink.send}</span>
        </button>
      </form>
      ${this.backLink()}
    `;
  }

  private async onEmailLink(e: Event): Promise<void> {
    const { email = '' } = this.fields(e);
    this.email = email.trim();
    const result = await this.run(() => Madauth.emailLink.send({ email }));
    if (!result) return;
    if (!result.isSuccess) {
      this.showError(result.error, 'email-link');
      return;
    }
    this.inboxPurpose = 'signin';
    this.view = 'check-inbox';
  }

  private renderForgot() {
    const s = this.strings;
    // Users of a provider (Google, GitHub, an OpenID Connect provider) have no password to reset: name the ones offered here.
    const providerNames = ['google', 'github', ...providerMethods()].filter((id) => providerFor(id)).map((id) => nameOfMethod(id, s));
    return html`
      <p class="lead">${s.forgotLead}</p>
      ${providerNames.length ? html`<p class="hint">${s.forgotProviderHint(providerNames.join(s.orList))}</p>` : null}
      <form part="form" class="forgot" @submit=${this.onForgot}>
        ${this.emailField()}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.sendEmail}</span>
        </button>
      </form>
      ${this.backLink()}
    `;
  }

  /** Prefills the address field with what the provider hinted at, unless the user has typed meanwhile. */
  private async suggestAddress(method: string): Promise<void> {
    const result = await Madauth.provider(method).addressSuggestion();
    if (!result.isSuccess) {
      this.showError(result.error, method);
      return;
    }
    if (result.suggestion && !this.email && this.view === 'email-address') this.email = result.suggestion;
  }

  /** The address step: a provider told no address, so the user types one, which its confirmation e-mail proves. */
  private renderEmailAddress() {
    const s = this.strings;
    return html`
      <p class="lead">${s.addressStep.lead(nameOfMethod(this.primary, s))}</p>
      <form part="form" class="email-address" @submit=${this.onAddress}
        @input=${(e: Event) => (this.email = (e.target as HTMLInputElement).value)}>
        ${this.emailField()}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.sendEmail}</span>
        </button>
      </form>
      ${this.backLink()}
    `;
  }

  private async onAddress(e: Event): Promise<void> {
    const { email = '' } = this.fields(e);
    this.email = email.trim();
    const result = await this.run(() => Madauth.provider(this.primary).submitAddress({ email: this.email }));
    if (!result) return;
    if (!result.isSuccess || result.user) {
      this.finish(this.primary, result.isSuccess ? { isSuccess: true, user: result.user! } : result);
      return;
    }
    this.inboxPurpose = 'address';
    this.view = 'check-inbox';
  }

  private renderCheckInbox() {
    const s = this.strings;
    const lead = this.inboxPurpose === 'signin' ? s.signInInboxLead : this.inboxPurpose === 'reset' ? s.resetInboxLead : s.inboxLead;
    return html`
      <p class="lead">${lead.before}<strong>${this.email}</strong>${lead.after}</p>
      ${this.inboxPurpose === 'confirm' || this.inboxPurpose === 'address' ? html`<p class="hint">${s.confirmProviderAddress(nameOfMethod(this.primary, s))}</p>` : null}
      <form part="form" class="code" @submit=${this.onCode}>
        <div class="field">
          <label for="code">${s.code}</label>
          <input part="input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" />
        </div>
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.continue}</span>
        </button>
      </form>
      <p class="links">
        <button class="link" part="link" type="button" data-action="resend" ?disabled=${this.busy}
          @click=${() => this.resend(this.inboxPurpose)}>${s.sendEmailAgain}</button>
        <button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${s.backToSignIn}</button>
      </p>
    `;
  }

  private renderReset() {
    const s = this.strings;
    return html`
      <form part="form" class="reset" @submit=${this.onReset}>
        ${this.email
          ? html`<input type="email" name="username" autocomplete="username" .value=${this.email} hidden />`
          : null}
        ${this.passwordField('new-password', s.newPassword)}
        <button part="method" class="submit" type="submit" ?disabled=${this.busy}>
          <span class="label">${s.setPassword}</span>
        </button>
      </form>
      ${this.backLink()}
    `;
  }

  /** The strength meter under a new password: four bars and a word, and whether the server's rules accept it. */
  private renderStrength() {
    const score = this.passwordScore;
    if (score === null) return null;
    const s = this.strings.strength;
    const enough = score >= (Madauth.password.policy?.minScore ?? 0);
    const text = enough ? s.levels[score] : `${s.levels[score]}: ${s.tooEasy}`;
    return html`
      <div class="strength" part="strength" data-score=${score} ?data-too-easy=${!enough}>
        <div class="bars" role="meter" aria-label=${s.label} aria-valuemin="0" aria-valuemax="4" aria-valuenow=${score} aria-valuetext=${text}>
          ${[1, 2, 3, 4].map((bar) => html`<span class=${bar <= Math.max(score, 1) ? 'on' : ''}></span>`)}
        </div>
        <span class="level" id="new-password-strength" aria-hidden="true">${text}</span>
      </div>
    `;
  }

  private emailField({ withPassword = false } = {}) {
    // Next to a password, `username`: password managers save and fill the address together with it. Without
    // one, `email`: on a `username` field the iCloud Passwords extension for Chrome opens its panel, with
    // nothing to fill there.
    // `webauthn`: the browser offers the user's passkeys in the field's autofill as well (see startConditional).
    const passkeys = this.view === 'signin' && this.passkeyAvailable ? ' webauthn' : '';
    return html`
      <div class="field">
        <label for="email">${this.strings.email}</label>
        <input part="input" id="email" name="email" type="email" autocomplete=${`${withPassword ? 'username' : 'email'}${passkeys}`} .value=${this.email} />
      </div>
    `;
  }

  /**
   * A password field with an eye button that shows what was typed. A new password (`new-password`) gets the
   * policy's minimum length and the strength meter under it, both read out with the field. `name` is the form
   * field's: another one tells the current password from the new one in a form with both.
   */
  private passwordField(id: 'password' | 'new-password', label: string, name = 'password') {
    const isNew = id === 'new-password';
    const minLength = isNew ? Madauth.password.policy?.minLength : undefined;
    const describedBy = [minLength ? 'new-password-hint' : '', isNew && this.passwordScore !== null ? 'new-password-strength' : '']
      .filter(Boolean)
      .join(' ');
    return html`
      <div class="field">
        <label for=${id}>${label}</label>
        <div class="password">
          <input part="input" id=${id} name=${name} type="password" autocomplete=${isNew ? 'new-password' : 'current-password'}
            aria-describedby=${describedBy || nothing} @input=${isNew ? this.onNewPassword : undefined} />
          <button class="reveal" type="button" aria-label=${this.strings.showPassword} aria-pressed="false" aria-controls=${id}
            @click=${this.togglePassword}>${eyeIcons}</button>
        </div>
        ${minLength ? html`<p class="hint" id="new-password-hint">${this.strings.minLength(minLength)}</p>` : null}
        ${isNew ? this.renderStrength() : null}
      </div>
    `;
  }

  /** The eye button: shows or hides the password in the field before it. */
  private togglePassword(e: Event): void {
    const button = e.currentTarget as HTMLButtonElement;
    setPasswordShown(button, button.getAttribute('aria-pressed') !== 'true');
  }

  /** A link that asks a question and names the action, e.g. "No account? Create one": only the action is underlined. */
  private questionLink(text: { question: string; action: string }, action: string, onClick: () => void) {
    return html`<button class="link question" part="link" type="button" data-action=${action} @click=${onClick}>${text.question} <span>${text.action}</span></button>`;
  }

  private backLink() {
    return html`
      <p class="links">
        <button class="link" part="link" type="button" data-action="back" @click=${() => this.goTo('signin')}>${this.strings.backToSignIn}</button>
      </p>
    `;
  }

  private renderRow(m: LoginMethod) {
    const { label, description } = this.strings.methods[m.id];
    return html`
      <button
        part="method"
        class="row"
        type="button"
        title=${description}
        data-method=${m.id}
        @click=${() => this.onMethodChosen(m)}
      >
        ${rowIcons[m.id]}
        <span class="label">${label}</span>
        ${chevronIcon}
      </button>
    `;
  }

  static override styles = css`
    :host {
      /* Follows the user's preference; a page can force a theme by setting color-scheme on the element. */
      color-scheme: light dark;
      --_primary: var(--madauth-primary, light-dark(#17181a, #f1f2f3));
      --_on-primary: light-dark(#fff, #17181a);
      --_radius: var(--madauth-radius, 14px);
      --_control-radius: max(0px, calc(var(--_radius) - 6px));
      --_group-radius: max(0px, calc(var(--_radius) - 4px));
      --_control-height: 44px;
      --_icon-size: 18px;
      /* Between a passkey's two icons. */
      --_icon-gap: 4px;
      --_surface: light-dark(#fff, #1b1c1f);
      --_text: light-dark(#17181a, #f1f2f3);
      --_muted: light-dark(#5c6066, #a6a9af);
      --_subtle: light-dark(#8f9298, #70747b);
      --_line: light-dark(#dedfe2, #2e3034);
      --_dialog-border: light-dark(rgb(23 24 26 / 0.08), #2e3034);
      --_button-bg: light-dark(#fff, #232428);
      --_button-border: light-dark(#d0d2d6, #3d4045);
      --_field-bg: light-dark(#fff, #141517);
      --_hover: light-dark(#f3f4f5, #26272b);
      --_shadow:
        0 24px 64px -12px light-dark(rgb(16 18 22 / 0.32), rgb(0 0 0 / 0.7)),
        0 2px 6px light-dark(rgb(16 18 22 / 0.08), rgb(0 0 0 / 0.4));
      /* Public Sans when the page has loaded it (see docs/styling.md), the system font otherwise. */
      font-family: var(--madauth-font, 'Public Sans Variable', 'Public Sans', system-ui, sans-serif);
    }

    @supports (color: oklch(from red l c h)) {
      :host {
        /* Whatever the primary color is: near-black text on a light one, white on a dark one. */
        --_on-primary: oklch(from var(--_primary) clamp(0.2, (0.6 - l) * 1000, 1) 0 0);
      }
    }

    dialog {
      width: min(400px, calc(100vw - 32px));
      box-sizing: border-box;
      padding: 0;
      border: 1px solid var(--_dialog-border);
      border-radius: var(--_radius);
      box-shadow: var(--_shadow);
      color: var(--_text);
      background: var(--_surface);
      font: inherit;
    }

    dialog::backdrop {
      background: light-dark(rgb(16 18 22 / 0.4), rgb(0 0 0 / 0.6));
    }

    .panel {
      position: relative;
      display: grid;
      gap: 20px;
      padding: 32px;
      font-size: 0.9375rem;
      letter-spacing: 0.02em;
    }

    button,
    input,
    select {
      font: inherit;
      letter-spacing: inherit;
      color: inherit;
    }

    button {
      cursor: pointer;
    }

    button:focus-visible {
      outline: 2px solid var(--_text);
      outline-offset: 2px;
    }

    header {
      /* Room for the close button, which sits in the panel's top right corner. */
      padding-right: 32px;
    }

    /* Focused only to move the focus into a new view (see focusView), so it shows no ring. */
    h2:focus {
      outline: none;
    }

    h2 {
      margin: 0;
      font-size: 1.375rem;
      font-weight: 600;
      line-height: 28px;
      letter-spacing: normal;
    }

    .icon {
      flex-shrink: 0;
      width: var(--_icon-size);
      height: var(--_icon-size);
      fill: none;
      stroke: currentColor;
      stroke-width: 1.75;
      stroke-linecap: round;
      stroke-linejoin: round;
    }

    /* Centered on the heading's line, with the icon at the panel's right padding. */
    .close {
      position: absolute;
      top: 24px;
      right: 20px;
      display: grid;
      place-items: center;
      width: 44px;
      height: 44px;
      padding: 0;
      border: none;
      border-radius: var(--_control-radius);
      color: var(--_muted);
      background: none;
    }

    .close:hover {
      color: var(--_text);
      background: var(--_hover);
    }

    .close .icon {
      stroke-width: 2;
    }

    .notice {
      display: flex;
      gap: 8px;
      margin: 0;
      padding: 10px 12px;
      font-size: 0.8125rem;
      line-height: 18px;
      border-radius: var(--_control-radius);
      background: var(--_hover);
    }

    .notice .icon {
      color: var(--_muted);
    }

    .error,
    .error .icon {
      color: light-dark(#b42318, #fda29b);
    }

    .error {
      background: light-dark(#fef3f2, rgb(240 68 56 / 0.12));
    }

    .buttons {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .button-slot {
      display: flex;
      justify-content: center;
      min-height: var(--_control-height);
    }

    /* Looks like the providers' buttons below it: as tall, in a slot's height, with their corners at most. */
    .passkey {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      width: 100%;
      height: 40px;
      margin-bottom: calc(var(--_control-height) - 40px);
      padding: 0 12px;
      font-weight: 500;
      border: 1px solid var(--_button-border);
      border-radius: min(4px, var(--_control-radius));
      background: var(--_button-bg);
    }

    .passkey:hover {
      background: var(--_hover);
    }

    .icons {
      display: flex;
      flex-shrink: 0;
      gap: var(--_icon-gap);
    }

    /* In a list with a passkey's two icons, every other row's icon takes as much room, so the labels line up. */
    ul:has(.icons) :is(.row, .method) > .icon:not(.chevron) {
      margin-inline-end: calc(var(--_icon-size) + var(--_icon-gap));
    }

    .divider {
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 0.8125rem;
      line-height: 18px;
      color: var(--_muted);
    }

    .divider::before,
    .divider::after {
      content: '';
      flex: 1;
      height: 1px;
      background: var(--_line);
    }

    form {
      display: grid;
      gap: 16px;
    }

    .field {
      display: grid;
      gap: 6px;
    }

    label,
    .field-label {
      font-size: 0.8125rem;
      font-weight: 500;
      line-height: 18px;
    }

    input {
      width: 100%;
      height: var(--_control-height);
      box-sizing: border-box;
      padding: 0 12px;
      border: 1px solid var(--_subtle);
      border-radius: var(--_control-radius);
      background: var(--_field-bg);
    }

    input:focus-visible,
    select:focus-visible {
      outline: 2px solid var(--_text);
      outline-offset: -1px;
    }

    select {
      width: 100%;
      height: var(--_control-height);
      padding: 0 8px;
      border: 1px solid var(--_subtle);
      border-radius: var(--_control-radius);
      background: var(--_field-bg);
    }

    /* The scopes of a new API key: a checkbox each, with what it allows and its name. */
    .scopes {
      display: grid;
      gap: 10px;
      margin: 0;
      padding: 0;
      border: none;
    }
    .scopes legend {
      margin-bottom: 6px;
      padding: 0;
      font-size: 0.8125rem;
      font-weight: 500;
      line-height: 18px;
    }
    .scope {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      font-size: inherit;
      font-weight: 400;
      line-height: 1.4;
    }
    .scope input {
      flex: none;
      width: 16px;
      height: 16px;
      margin: 2px 0 0;
    }

    .api-key {
      display: block;
      padding: 12px 16px;
      word-break: break-all;
      user-select: all;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      border: 1px solid var(--_line);
      border-radius: var(--_group-radius);
    }

    /* A password field and its eye button, which sits inside the field on the right. */
    .password {
      position: relative;
    }

    .password input {
      padding-right: var(--_control-height);
    }

    .reveal {
      position: absolute;
      top: 0;
      right: 0;
      display: grid;
      place-items: center;
      width: var(--_control-height);
      height: var(--_control-height);
      padding: 0;
      border: none;
      border-radius: var(--_control-radius);
      color: var(--_muted);
      background: none;
    }

    .reveal:hover {
      color: var(--_text);
    }

    .reveal:focus-visible {
      outline-offset: -4px;
    }

    .reveal[aria-pressed='true'] .eye,
    .reveal:not([aria-pressed='true']) .eye-off {
      display: none;
    }

    .submit {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      height: var(--_control-height);
      margin-top: 4px;
      padding: 0 16px;
      font-weight: 600;
      border: none;
      border-radius: var(--_control-radius);
      color: var(--_on-primary);
      background: var(--_primary);
    }

    .submit:hover {
      background: color-mix(in srgb, var(--_primary) 86%, var(--_surface));
    }

    .others {
      display: grid;
      gap: 10px;
      margin-top: 4px;
    }

    h3 {
      margin: 0;
      font-size: 0.8125rem;
      font-weight: 400;
      line-height: 18px;
      color: var(--_muted);
    }

    ul {
      list-style: none;
      margin: 0;
      padding: 0;
      border: 1px solid var(--_line);
      border-radius: var(--_group-radius);
    }

    li + li {
      border-top: 1px solid var(--_line);
    }

    .row {
      width: 100%;
      display: flex;
      align-items: center;
      gap: 12px;
      height: calc(var(--_control-height) + 4px);
      padding: 0 12px 0 14px;
      text-align: left;
      font-weight: 500;
      border: none;
      border-radius: 0;
      background: none;
    }

    li:first-child .row {
      border-top-left-radius: calc(var(--_group-radius) - 1px);
      border-top-right-radius: calc(var(--_group-radius) - 1px);
    }

    li:last-child .row {
      border-bottom-left-radius: calc(var(--_group-radius) - 1px);
      border-bottom-right-radius: calc(var(--_group-radius) - 1px);
    }

    .row .label {
      flex: 1;
    }

    /* A row with a line of details under its label (the admin dialog's providers and kinds): as tall as it needs. */
    .row.detailed {
      height: auto;
      min-height: calc(var(--_control-height) + 4px);
      padding-top: 6px;
      padding-bottom: 6px;
    }

    .row .icon {
      color: var(--_muted);
    }

    .row .chevron {
      width: 16px;
      height: 16px;
      stroke-width: 2;
      color: var(--_subtle);
    }

    .row:hover {
      background: var(--_hover);
    }

    .row:hover .icon {
      color: var(--_text);
    }

    .submit:disabled,
    .link:disabled {
      opacity: 0.6;
      cursor: default;
    }

    .lead {
      margin: 0;
      line-height: 1.5;
    }

    .consent-scopes {
      margin: 0;
      padding-inline-start: 1.25rem;
      line-height: 1.5;
    }

    .hint {
      margin: 0;
      font-size: 0.8125rem;
      line-height: 18px;
      color: var(--_muted);
    }

    .strength {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 0.8125rem;
      line-height: 18px;
      color: var(--_muted);
    }

    .strength .bars {
      display: flex;
      flex: 0 0 96px;
      gap: 4px;
    }

    .strength .bars span {
      flex: 1;
      height: 4px;
      border-radius: 2px;
      background: var(--_line);
    }

    .strength .bars span.on {
      background: var(--_primary);
    }

    .strength[data-too-easy] .level {
      color: light-dark(#b42318, #fda29b);
    }

    .strength[data-too-easy] .bars span.on {
      background: light-dark(#b42318, #fda29b);
    }

    .optional {
      font-weight: 400;
      color: var(--_muted);
    }

    .links {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      /* 12px between wrapped rows: the links' tap targets reach 6px beyond their text (see .link). */
      gap: 12px 16px;
      margin: -4px 0 0;
    }

    /* The padding makes a 30px tap target; the negative margin keeps the layout as without it. */
    .link {
      margin: -6px 0;
      padding: 6px 0;
      border: none;
      background: none;
      font-size: 0.8125rem;
      line-height: 18px;
      text-decoration: underline;
      text-underline-offset: 2px;
      color: var(--_muted);
    }

    .link:hover:not(:disabled) {
      color: var(--_text);
    }

    /* "by madAuth" at the bottom of every view. */
    .branding {
      margin: -4px 0 -12px;
      font-size: 0.75rem;
      line-height: 18px;
      text-align: center;
      color: var(--_muted);
    }

    /* The padding makes a 24px tap target; the negative margin keeps the layout as without it. */
    .branding a {
      display: inline-block;
      margin: -3px 0;
      padding: 3px 0;
      color: inherit;
      text-underline-offset: 2px;
    }

    .branding a:hover {
      color: var(--_text);
    }

    /* "No account? Create one": only the action is underlined. */
    .link.question {
      text-decoration: none;
    }

    .link.question span {
      text-decoration: underline;
    }

    .error .link {
      display: block;
      margin: -2px 0 -6px;
      color: inherit;
    }

    .method-list,
    .app-actions,
    .preferred-factor {
      margin: 0 0 16px;
    }
    .method {
      display: flex;
      align-items: center;
      gap: 12px;
      min-height: calc(var(--_control-height) + 4px);
      padding: 6px 12px 6px 14px;
    }
    .method .icon {
      flex: none;
      color: var(--_muted);
    }
    .method-text {
      display: flex;
      flex: 1;
      flex-direction: column;
      min-width: 0;
    }
    .method-text .hint {
      margin: 0;
    }
    .method .link {
      margin: 0;
    }

    .qr {
      display: block;
      width: 176px;
      height: 176px;
      margin: 0 auto;
      padding: 8px;
      box-sizing: content-box;
      border-radius: var(--_control-radius);
      /* Dark on light in both themes: not every authenticator app reads an inverted code. */
      color: #000;
      background: #fff;
    }

    .secret,
    .codes {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      letter-spacing: 0.06em;
    }

    .secret {
      user-select: all;
      color: var(--_text);
    }

    .codes {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px 16px;
      margin: 0;
      padding: 12px 16px;
      list-style: none;
      line-height: 24px;
      border: 1px solid var(--_line);
      border-radius: var(--_group-radius);
    }

    @media (max-width: 480px) {
      :host {
        --_control-height: 48px;
      }
      .close {
        top: 16px;
        right: 12px;
      }
      .panel {
        padding: 24px;
        /* 16px text keeps iOS from zooming into a focused field. */
        font-size: 1rem;
      }
      label,
      h3 {
        font-size: 0.875rem;
      }
    }
  `;
}

declare global {
  interface HTMLElementTagNameMap {
    'madauth-login': MadauthLogin;
  }
  interface HTMLElementEventMap {
    'madauth-signed-in': CustomEvent<SignedInDetail>;
    'madauth-cancel': CustomEvent<void>;
    'madauth-device-decided': CustomEvent<DeviceDecidedDetail>;
    'madauth-consent-decided': CustomEvent<ConsentDecidedDetail>;
    'madauth-error': CustomEvent<ErrorDetail>;
    'madauth-authenticator-enabled': CustomEvent<AuthenticatorEnabledDetail>;
    'madauth-authenticator-failed': CustomEvent<AuthenticatorFailedDetail>;
    'madauth-sms-enabled': CustomEvent<SmsEnabledDetail>;
    'madauth-sms-failed': CustomEvent<SmsFailedDetail>;
    'madauth-passkey-added': CustomEvent<PasskeyAddedDetail>;
  }
}

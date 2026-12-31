// Sign-in providers, which admins configure while the server runs: Google, GitHub, Microsoft (see microsoft.ts), Apple
// (see apple.ts), Facebook (facebook.ts), X (x.ts) and generic OpenID Connect providers (the kind `oidc`, e.g. Okta,
// Keycloak, and the presets GitLab, LinkedIn and Slack; see oidc.ts and oidc-presets.ts). They
// are kept in the store as one setting, `providers`, like the sign-in methods; each client secret is encrypted by the
// key service, so the store alone doesn't reveal it. See "Providers" in docs/server.md.
import { appleKeyPem, isAppleId, isBundleId } from './apple.js';
import { connectionIssuerProblem, isConnection, parseDomains } from './enterprise.js';
import type { KeyService } from './key-service.js';
import { isTenant } from './microsoft.js';
import { isIssuer } from './oidc.js';
import { OIDC_PRESETS, PRESET_RULES, isOidcPreset, type OidcPreset } from './oidc-presets.js';
import type { Settings } from './settings.js';

/** The id of the setting that holds the providers. */
export const PROVIDERS_SETTING = 'providers';
/**
 * Each OpenID Connect provider's id with its issuer, kept when the provider is removed: the id's accounts
 * (`oidc:<id>:<sub>`) are that issuer's users, so the id comes back only with the same issuer.
 */
export const PROVIDER_ISSUERS_SETTING = 'provider-issuers';

/** The kinds of providers madAuth has. */
export const PROVIDER_KINDS = ['google', 'github', 'microsoft', 'apple', 'facebook', 'x', 'oidc'] as const;
export type ProviderKind = (typeof PROVIDER_KINDS)[number];
/** The kinds that exist once, with the kind as their id. */
export const BUILT_IN_KINDS = ['google', 'github', 'microsoft', 'apple', 'facebook', 'x'] as const;
export type BuiltInKind = (typeof BUILT_IN_KINDS)[number];

const isProviderKind = (value: unknown): value is ProviderKind => (PROVIDER_KINDS as readonly unknown[]).includes(value);
const isBuiltInKind = (value: unknown): value is BuiltInKind => (BUILT_IN_KINDS as readonly unknown[]).includes(value);

/** What a built-in provider's button says when the admin gives it no name. */
const DEFAULT_NAMES: Record<BuiltInKind, string> = { google: 'Google', github: 'GitHub', microsoft: 'Microsoft', apple: 'Apple', facebook: 'Facebook', x: 'X' };

/** What an OpenID Connect provider's id looks like: it names its method, routes and accounts. */
const PROVIDER_ID = /^[a-z][a-z0-9-]{1,31}$/;
/** Ids an OpenID Connect provider can't have: madAuth's own methods and kinds, and `totp`, the authenticator app's id before 0.6. */
export const RESERVED_IDS = ['password', 'authenticator', 'email-link', 'passkey', 'sms', 'google', 'github', 'microsoft', 'apple', 'facebook', 'x', 'totp'];

/** Whether `value` can be an OpenID Connect provider's id, and so its method's id in the settings. */
export const isProviderId = (value: unknown): value is string => typeof value === 'string' && PROVIDER_ID.test(value) && !RESERVED_IDS.includes(value);

/** The built-in kinds whose sign-in is the OpenID Connect providers' routes (routes/oidc.ts), with their kind as their id. */
const PROVIDER_ROUTE_KINDS: readonly string[] = ['microsoft', 'apple', 'facebook', 'x'];

/**
 * The kinds whose sign-in is the OpenID Connect providers' routes (routes/oidc.ts): their methods exist only while
 * an admin has added the provider, by its id. Microsoft's, Apple's, Facebook's and X's ids are their kinds.
 */
export const isProviderMethodKind = (kind: ProviderKind): boolean => kind === 'oidc' || PROVIDER_ROUTE_KINDS.includes(kind);

/** Whether `value` is the method of such a provider: an OpenID Connect provider's id, `microsoft`, `apple`, `facebook` or `x`. */
export const isProviderMethod = (value: unknown): value is string => isProviderId(value) || PROVIDER_ROUTE_KINDS.includes(value as string);

/** The scopes every OpenID Connect sign-in asks for; an admin may add more. */
export const OIDC_SCOPES = ['openid', 'email', 'profile'];
const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,128}$/;
const MAX_SCOPES = 20;

/** A provider as the setting holds it. Times are milliseconds since 1970. */
export interface StoredProvider {
  /** How the sign-in methods, routes and accounts name it: its kind, for the built-in kinds. */
  id: string;
  kind: ProviderKind;
  /** What the sign-in dialog's button says, e.g. "Google". */
  name: string;
  clientId: string;
  /** The client secret, encrypted by the key service; null without one (Google's One Tap needs none). */
  secret: string | null;
  createdAt: number;
  updatedAt: number;
  /** OpenID Connect: the issuer, exactly as the provider names it; its discovery document says where the rest is. */
  issuer?: string;
  /** OpenID Connect: the scopes asked for beyond {@link OIDC_SCOPES}. */
  scopes?: string[];
  /** OpenID Connect: whether its addresses count as verified without `email_verified` (the operator's own provider). */
  trustEmail?: boolean;
  /** OpenID Connect: the preset it was added with (GitLab, LinkedIn, Slack), which the button's logo and the flow follow; see oidc-presets.ts. */
  preset?: OidcPreset;
  /**
   * The e-mail domains, normalized, that make the provider an enterprise connection (see enterprise.ts): it signs in
   * only addresses in them. Absent on every other provider.
   */
  domains?: string[];
  /** An enterprise connection: whether a new address gets an account at its first sign-in. */
  signUp?: boolean;
  /** Microsoft: whose accounts sign in, `common`, `organizations`, `consumers` or a tenant id (see microsoft.ts). */
  tenant?: string;
  /** Apple: the Team ID of the developer account, which signs the client secret (`secret` holds its `.p8` key). */
  teamId?: string;
  /** Apple: the Key ID of that key. */
  keyId?: string;
  /** Apple: the App IDs (bundle identifiers) of the native apps whose identity tokens sign in, see routes/apple.ts. */
  bundleIds?: string[];
}

/**
 * What an admin sets of a provider: `clientSecret` in plain text, null to remove it, absent to keep it. Every
 * field is checked by {@link parseProviderFields}.
 */
export interface ProviderFields {
  name?: string;
  clientId?: string;
  clientSecret?: string | null;
  /** OpenID Connect only, and only when it is added. */
  issuer?: string;
  /** OpenID Connect only: the scopes beyond {@link OIDC_SCOPES}. */
  scopes?: string[];
  /** OpenID Connect only. */
  trustEmail?: boolean;
  /** OpenID Connect only, and only when it is added. */
  preset?: OidcPreset;
  /** OpenID Connect only: makes it an enterprise connection, when it is added; later only a connection's can change. */
  domains?: string[];
  /** Enterprise connections only. */
  signUp?: boolean;
  /** Microsoft only. */
  tenant?: string;
  /** Apple only. */
  teamId?: string;
  keyId?: string;
  bundleIds?: string[];
}

/** Another connection, `id`, has the domain already. */
export type DomainTaken = { error: 'domain_taken'; id: string; domain: string };

export type ProviderProblem = { error: 'invalid_provider'; message: string };

const MAX_NAME = 64;
const MAX_SECRET = 512;
const MAX_BUNDLE_IDS = 20;
/**
 * Limits that keep every `provider.*` webhook call, and the `methods` a user's e-mails list, within what AWS KMS signs
 * (see webhook-size.test.ts): the issuer and the extra scopes and bundle identifiers, each all together, in characters
 * (all three are ASCII), and the number of providers.
 */
const MAX_ISSUER = 256;
const MAX_SCOPES_LENGTH = 512;
const MAX_BUNDLE_IDS_LENGTH = 512;
export const MAX_PROVIDERS = 20;
/** How many enterprise connections there can be, beside the other providers: they are read together with every request. */
export const MAX_CONNECTIONS = 50;
const FIELDS = ['kind', 'id', 'name', 'clientId', 'clientSecret', 'issuer', 'scopes', 'trustEmail', 'preset', 'domains', 'signUp', 'tenant', 'teamId', 'keyId', 'bundleIds'];
const OIDC_FIELDS = ['issuer', 'scopes', 'trustEmail', 'preset', 'domains', 'signUp'];
const APPLE_FIELDS = ['teamId', 'keyId', 'bundleIds'];
const CLIENT_ID_PATTERNS: Record<ProviderKind, RegExp> = {
  google: /^[\w.-]+\.apps\.googleusercontent\.com$/,
  github: /^[A-Za-z0-9._-]{1,100}$/,
  // The application (client) ID of the app registration: a GUID.
  microsoft: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
  // The Services ID: reverse-DNS, like a bundle identifier.
  apple: /^[A-Za-z0-9.-]{1,255}$/,
  // The App ID of the Meta app: digits.
  facebook: /^\d{1,32}$/,
  // The OAuth 2.0 Client ID of the X app.
  x: /^[A-Za-z0-9._~-]{1,255}$/,
  oidc: /^[\x21-\x7E]{1,255}$/,
};

const problem = (message: string): ProviderProblem => ({ error: 'invalid_provider', message });

/**
 * The kind and id of a provider to add, from an admin's request: a built-in kind has its kind as its id, an
 * OpenID Connect provider the id the admin gives it.
 */
export function parseProviderKind(data: Record<string, unknown>): { kind: ProviderKind; id: string } | ProviderProblem {
  if (!isProviderKind(data.kind)) return problem(`kind must be one of ${PROVIDER_KINDS.join(', ')}.`);
  if (isBuiltInKind(data.kind)) {
    if (data.id !== undefined && data.id !== data.kind) return problem(`A ${DEFAULT_NAMES[data.kind]} provider has the id "${data.kind}".`);
    return { kind: data.kind, id: data.kind };
  }
  // A preset's provider is called by the preset unless the admin names it otherwise (a second GitLab, say).
  const id = data.id === undefined && isOidcPreset(data.preset) ? data.preset : data.id;
  if (typeof id !== 'string' || !PROVIDER_ID.test(id)) {
    return problem('An OpenID Connect provider needs an id of 2 to 32 lower-case letters, digits and "-", starting with a letter, e.g. "okta".');
  }
  if (RESERVED_IDS.includes(id)) return problem(`"${id}" is one of madAuth's own methods: give the provider another id.`);
  return { kind: data.kind, id };
}

/** Scopes as an admin sends them, space-separated, without those every sign-in asks for; null if they are none. */
function parseScopes(value: unknown): string[] | null {
  if (typeof value !== 'string') return null;
  const scopes = [...new Set(value.split(' ').filter(Boolean))].filter((scope) => !OIDC_SCOPES.includes(scope));
  return scopes.length <= MAX_SCOPES && scopes.join(' ').length <= MAX_SCOPES_LENGTH && scopes.every((scope) => SCOPE.test(scope)) ? scopes : null;
}

/** What a provider of `kind` is called in the messages about its fields. */
const KIND_NAMES: Record<ProviderKind, string> = { ...DEFAULT_NAMES, oidc: 'OpenID Connect' };

/** Apple's bundle identifiers as an admin sends them, one or several separated by spaces or commas, or an array; null if one is none. */
function parseBundleIds(value: unknown): string[] | null {
  const given = Array.isArray(value) ? value : typeof value === 'string' ? value.split(/[\s,]+/) : null;
  if (!given) return null;
  const ids = [...new Set(given.filter((id) => id !== ''))];
  return ids.length <= MAX_BUNDLE_IDS && ids.every(isBundleId) && ids.join(' ').length <= MAX_BUNDLE_IDS_LENGTH ? (ids as string[]) : null;
}

/** The fields of an enterprise connection (`domains`, `signUp`), checked; `isOne`: whether the provider is or becomes one. */
function parseConnectionFields(data: Record<string, unknown>, isOne: boolean, issuer: unknown): Pick<ProviderFields, 'domains' | 'signUp'> | ProviderProblem {
  const { domains, signUp, trustEmail, preset } = data;
  if (!isOne) {
    // Its users' addresses were never held to a domain, and a connection without one would be a button for everyone.
    if (domains !== undefined) return problem("Only a new provider can be made an enterprise connection: remove this one and add it again with the same id, the same issuer and its domains; its users' accounts stay.");
    return signUp === undefined ? {} : problem('"signUp" is a field of enterprise connections only, the OpenID Connect providers with domains.');
  }
  if (preset !== undefined) return problem("An enterprise connection is the company's own identity provider, which has no preset.");
  if (trustEmail === true) return problem('An enterprise connection has no trustEmail: its addresses count within its domains, unless it says email_verified: false.');
  if (signUp !== undefined && typeof signUp !== 'boolean') return problem('signUp must be true or false.');
  const publicOne = publicIssuerOf(issuer);
  const wrongIssuer = publicOne ? `Anyone can sign up at ${publicOne.name}, so it can't vouch for a company's addresses.` : typeof issuer === 'string' ? connectionIssuerProblem(issuer) : null;
  if (wrongIssuer) return problem(wrongIssuer);
  const switchable = typeof signUp === 'boolean' ? { signUp } : {};
  if (domains === undefined) return switchable;
  const parsed = parseDomains(domains);
  return 'problem' in parsed ? problem(parsed.problem) : { ...parsed, ...switchable };
}

/** The connection among `providers`, other than `id`, that has one of `domains` already, with that domain. */
const domainTaken = (providers: readonly StoredProvider[], id: string, domains: readonly string[]): { id: string; domain: string } | undefined =>
  providers.flatMap((p) => (p.id === id ? [] : (p.domains ?? []).filter((domain) => domains.includes(domain)).map((domain) => ({ id: p.id, domain }))))[0];

/**
 * The fields an admin sends for a provider of `kind`, checked. `adding` asks for what a new provider needs:
 * a client ID, the secret of the kinds that exchange the code on the server, Microsoft's tenant, and Apple's
 * Team ID and Key ID. Apple's `clientSecret` is the `.p8` key, kept as PEM; whether it is an ES256 key is
 * checked where it is imported (the routes do that once, when it is set).
 */
export function parseProviderFields(
  kind: ProviderKind,
  data: Record<string, unknown>,
  adding: boolean,
  current?: Pick<StoredProvider, 'preset' | 'issuer' | 'domains'>,
): ProviderFields | ProviderProblem {
  // A field madAuth doesn't have would otherwise be dropped without a word.
  const unknown = Object.keys(data).find((key) => !FIELDS.includes(key));
  if (unknown) return problem(`"${unknown}" is not a field of a provider: it has ${FIELDS.join(', ')}.`);
  const { name, clientId, scopes, trustEmail, preset, tenant, teamId, keyId, bundleIds } = data;
  const oidc = kind === 'oidc';
  const apple = kind === 'apple';
  const notHere = OIDC_FIELDS.find((field) => !oidc && data[field] !== undefined);
  if (notHere) return problem(`"${notHere}" is a field of OpenID Connect providers only.`);
  if (kind !== 'microsoft' && tenant !== undefined) return problem('"tenant" is a field of the Microsoft provider only.');
  const appleOnly = APPLE_FIELDS.find((field) => !apple && data[field] !== undefined);
  if (appleOnly) return problem(`"${appleOnly}" is a field of the Apple provider only.`);
  // Apple's secret is the key file's text: with its line breaks as `\n`, or on one line, it is still the key.
  const clientSecret = apple && typeof data.clientSecret === 'string' ? (appleKeyPem(data.clientSecret) ?? '') : data.clientSecret;
  if (preset !== undefined && (!adding || !isOidcPreset(preset))) {
    return problem(adding ? `preset must be one of ${OIDC_PRESETS.join(', ')}.` : "A provider's preset can't change: add a new provider instead.");
  }
  const rules = isOidcPreset(preset) ? PRESET_RULES[preset] : undefined;
  // A preset knows the issuer; only GitLab's can be another, the operator's own instance.
  if (rules && !rules.ownIssuer && data.issuer !== undefined && data.issuer !== rules.issuer) {
    return problem(`The ${rules.name} preset's issuer is "${rules.issuer}": leave issuer out.`);
  }
  const issuer = data.issuer === undefined && rules ? rules.issuer : data.issuer;
  if (name === undefined ? adding && oidc && !rules : typeof name !== 'string' || !name.trim() || name.trim().length > MAX_NAME) {
    return problem(`name must be text of 1 to ${MAX_NAME} characters: the sign-in button says "Continue with <name>".`);
  }
  if (clientId === undefined ? adding : typeof clientId !== 'string' || !CLIENT_ID_PATTERNS[kind].test(clientId)) {
    return problem(
      kind === 'google'
        ? 'clientId must be the client ID of a Google OAuth client, ending with ".apps.googleusercontent.com".'
        : kind === 'github'
          ? 'clientId must be the client ID of a GitHub OAuth App.'
          : kind === 'microsoft'
            ? 'clientId must be the application (client) ID of an app registration in Microsoft Entra, a GUID.'
            : kind === 'apple'
              ? 'clientId must be the Services ID of the Apple developer account, e.g. "com.example.app.web".'
              : kind === 'facebook'
                ? 'clientId must be the App ID of the Meta app, its digits.'
                : kind === 'x'
                  ? 'clientId must be the OAuth 2.0 Client ID of the X app.'
                  : 'clientId must be the client ID the provider gave madAuth: up to 255 characters, no spaces.',
    );
  }
  const secretGiven = clientSecret !== undefined && clientSecret !== null;
  if (secretGiven && (typeof clientSecret !== 'string' || !clientSecret || clientSecret.length > MAX_SECRET)) {
    return problem(
      apple
        ? 'clientSecret must be the private key Apple gave for the Key ID, the text of the .p8 file ("-----BEGIN PRIVATE KEY-----" to "-----END PRIVATE KEY-----").'
        : `clientSecret must be text of 1 to ${MAX_SECRET} characters${kind === 'google' ? ', or null to remove it' : ''}.`,
    );
  }
  // GitHub only has the redirect flow, in which the server exchanges the code with the secret; madAuth is a
  // confidential client of Microsoft and of every OpenID Connect provider.
  if (kind !== 'google' && (clientSecret === null || (adding && !secretGiven))) {
    return problem(apple ? 'An Apple provider needs its clientSecret: the private key of the .p8 file.' : `A ${KIND_NAMES[kind]} provider needs its clientSecret.`);
  }
  // No default: which accounts sign in is the operator's choice. It can change, since accounts are `<tid>:<oid>`.
  if (kind === 'microsoft' && (tenant === undefined ? adding : !isTenant(tenant))) {
    return problem('tenant must be "common" (work, school and personal accounts), "organizations", "consumers" or the id of one tenant (a GUID).');
  }
  if (oidc && (issuer === undefined ? adding : !adding)) {
    return problem(adding ? 'An OpenID Connect provider needs its issuer, e.g. "https://gitlab.com".' : "An OpenID Connect provider's issuer can't change: its accounts belong to it. Add a new provider instead.");
  }
  if (issuer !== undefined && (!isIssuer(issuer) || !/^[\x21-\x7E]+$/.test(issuer) || issuer.length > MAX_ISSUER)) {
    return problem(`issuer must be an https URL without a query, e.g. "https://gitlab.com" (http only on localhost), of at most ${MAX_ISSUER} characters.`);
  }
  const extraScopes = scopes === undefined ? undefined : parseScopes(scopes);
  if (extraScopes === null) {
    return problem(`scopes must be up to ${MAX_SCOPES} scope names, separated by spaces, ${MAX_SCOPES_LENGTH} characters in all; ${OIDC_SCOPES.join(', ')} are always asked for.`);
  }
  if (trustEmail !== undefined && typeof trustEmail !== 'boolean') return problem('trustEmail must be true or false.');
  // Anyone can make an account at gitlab.com, LinkedIn or Slack with an address they don't own: only the
  // provider's own `email_verified` counts there, with a preset or without. A self-hosted GitLab's operator may
  // vouch for its addresses.
  const publicOne = trustEmail === true ? publicIssuerOf(issuer ?? current?.issuer) : undefined;
  if (publicOne) {
    return problem(`trustEmail can't be true for ${publicOne.name} at ${publicOne.issuer}: anyone can sign up there, so only its email_verified counts.`);
  }
  const connection = parseConnectionFields(data, adding ? data.domains !== undefined : current?.domains !== undefined, issuer);
  if ('error' in connection) return connection;
  if (apple && (teamId === undefined ? adding : !isAppleId(teamId))) return problem('teamId must be the Team ID of the Apple developer account: 10 letters and digits.');
  if (apple && (keyId === undefined ? adding : !isAppleId(keyId))) return problem('keyId must be the Key ID of the Sign in with Apple key: 10 letters and digits.');
  const appIds = bundleIds === undefined ? undefined : parseBundleIds(bundleIds);
  if (appIds === null) {
    return problem(`bundleIds must be up to ${MAX_BUNDLE_IDS} App IDs (bundle identifiers, e.g. "com.example.app"), separated by spaces, ${MAX_BUNDLE_IDS_LENGTH} characters in all.`);
  }
  return {
    ...(typeof name === 'string' ? { name: name.trim() } : {}),
    ...(typeof clientId === 'string' ? { clientId } : {}),
    ...(clientSecret === undefined ? {} : { clientSecret: clientSecret as string | null }),
    ...(typeof issuer === 'string' ? { issuer } : {}),
    ...(extraScopes === undefined ? {} : { scopes: extraScopes }),
    ...(trustEmail === undefined ? {} : { trustEmail }),
    ...(isOidcPreset(preset) ? { preset } : {}),
    ...connection,
    ...(typeof tenant === 'string' ? { tenant: tenant.toLowerCase() } : {}),
    ...(typeof teamId === 'string' ? { teamId } : {}),
    ...(typeof keyId === 'string' ? { keyId } : {}),
    ...(appIds === undefined ? {} : { bundleIds: appIds }),
  };
}

/**
 * How a message names a method: by `names` (madAuth's own methods, each message has its wording), else an
 * OpenID Connect provider's method, its id, by the name its admin gave it.
 */
export const nameOfMethod = (names: Partial<Record<string, string>>, providers: StoredProvider[], method: string): string =>
  names[method] ?? providers.find((provider) => provider.id === method)?.name ?? method;

/** The provider with the id `id` among `providers` (e.g. a request's, see `MethodsNow`), or undefined; a built-in kind's id is its kind. */
export const providerOf = (from: { providers: StoredProvider[] }, id: string): StoredProvider | undefined =>
  from.providers.find((provider) => provider.id === id);

/** An issuer as compared with the presets': the host in lower case (as `URL` gives it), no trailing slash. */
const comparableIssuer = (issuer: string): string => {
  const url = new URL(issuer);
  return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, '')}`;
};

/**
 * The preset whose issuer `issuer` is, if it is one where anyone signs up with an address they don't own
 * (gitlab.com, LinkedIn, Slack), whether the provider was added with the preset or not; a self-hosted GitLab is none.
 */
export function publicIssuerOf(issuer: unknown): { name: string; issuer: string } | undefined {
  if (typeof issuer !== 'string' || !URL.canParse(issuer)) return undefined;
  const wanted = comparableIssuer(issuer);
  return OIDC_PRESETS.map((preset) => PRESET_RULES[preset]).find((rules) => comparableIssuer(rules.issuer) === wanted);
}

/**
 * A stored provider as madAuth uses it: `trustEmail` reads as off at a public issuer, where 0.7.5 still let an
 * admin set it, so its unverified addresses are confirmed by e-mail like any other provider's.
 */
const effective = (provider: StoredProvider): StoredProvider =>
  provider.kind === 'oidc' && provider.trustEmail && publicIssuerOf(provider.issuer) ? { ...provider, trustEmail: false } : provider;

/** Whether a stored value is a provider this version knows; others are left out. */
function isStoredProvider(value: unknown): value is StoredProvider {
  const p = value as StoredProvider;
  return (
    !!p &&
    typeof p === 'object' &&
    isProviderKind(p.kind) &&
    (isBuiltInKind(p.kind) ? p.id === p.kind : PROVIDER_ID.test(p.id) && !RESERVED_IDS.includes(p.id)) &&
    typeof p.name === 'string' &&
    typeof p.clientId === 'string' &&
    (p.secret === null || typeof p.secret === 'string') &&
    typeof p.createdAt === 'number' &&
    typeof p.updatedAt === 'number' &&
    (p.kind !== 'oidc' ||
      (isIssuer(p.issuer) &&
        Array.isArray(p.scopes) &&
        p.scopes.every((scope) => typeof scope === 'string') &&
        typeof p.trustEmail === 'boolean' &&
        (p.preset === undefined || isOidcPreset(p.preset)))) &&
    // Without its domains a connection must not be read as a provider for everyone.
    (p.domains === undefined || (p.kind === 'oidc' && Array.isArray(p.domains) && p.domains.length > 0 && p.domains.every((domain) => typeof domain === 'string') && typeof p.signUp === 'boolean')) &&
    (p.kind !== 'microsoft' || isTenant(p.tenant)) &&
    (p.kind !== 'apple' || (isAppleId(p.teamId) && isAppleId(p.keyId) && Array.isArray(p.bundleIds) && p.bundleIds.every(isBundleId)))
  );
}

export class Providers {
  private warned = false;

  constructor(
    private readonly settings: Settings,
    private readonly keys: KeyService,
  ) {}

  /** The providers in the store, in the order they were added. One in a form this version doesn't know is left out, with a warning once. */
  async list(): Promise<StoredProvider[]> {
    return this.parse(await this.settings.get<unknown>(PROVIDERS_SETTING));
  }

  private parse(value: unknown): StoredProvider[] {
    const stored = Array.isArray(value) ? value : [];
    const known = stored.filter(isStoredProvider).map(effective);
    if ((known.length !== stored.length || (value !== undefined && !Array.isArray(value))) && !this.warned) {
      this.warned = true;
      console.warn('[madauth] Some stored sign-in providers are not in the form this version expects and are left out. An admin adds them again.');
    }
    return known;
  }

  /**
   * Adds a provider of `kind` under `id` (both from {@link parseProviderKind}), with `fields` checked by
   * {@link parseProviderFields}; refused if one with the id exists, or if the id of an OpenID Connect provider
   * was another issuer's (`issuer_bound`, with that issuer), or another connection has one of the domains (`domain_taken`).
   */
  async add(
    kind: ProviderKind,
    id: string,
    fields: ProviderFields,
    by: string | null,
  ): Promise<{ provider: StoredProvider } | { error: 'provider_exists' } | { error: 'too_many_providers' } | { error: 'issuer_bound'; issuer: string } | DomainTaken> {
    // Why the list has no place for it. Asked before the id is bound to the issuer, which is for good, and again at the write.
    const refusal = (providers: readonly StoredProvider[]) => {
      if (providers.some((p) => p.id === id)) return { error: 'provider_exists' } as const;
      // Connections and the other providers are counted apart.
      const connection = fields.domains !== undefined;
      if (providers.filter((p) => isConnection(p) === connection).length >= (connection ? MAX_CONNECTIONS : MAX_PROVIDERS)) return { error: 'too_many_providers' } as const;
      const taken = domainTaken(providers, id, fields.domains ?? []);
      return taken ? ({ error: 'domain_taken', ...taken } as const) : null;
    };
    const refused = refusal(await this.list());
    if (refused) return refused;
    if (kind === 'oidc') {
      const bound = await this.bindIssuer(id, fields.issuer!, by);
      if (bound !== fields.issuer) return { error: 'issuer_bound', issuer: bound };
    }
    const now = Date.now();
    const provider: StoredProvider = {
      id,
      kind,
      name: fields.name ?? (isBuiltInKind(kind) ? DEFAULT_NAMES[kind] : fields.preset ? PRESET_RULES[fields.preset].name : id),
      clientId: fields.clientId!,
      secret: fields.clientSecret ? await this.encrypt(fields.clientSecret) : null,
      createdAt: now,
      updatedAt: now,
      ...(kind === 'oidc' ? { issuer: fields.issuer!, scopes: fields.scopes ?? [], trustEmail: fields.trustEmail ?? false, ...(fields.preset ? { preset: fields.preset } : {}) } : {}),
      ...(fields.domains ? { domains: fields.domains, signUp: fields.signUp ?? true } : {}),
      ...(kind === 'microsoft' ? { tenant: fields.tenant! } : {}),
      ...(kind === 'apple' ? { teamId: fields.teamId!, keyId: fields.keyId!, bundleIds: fields.bundleIds ?? [] } : {}),
    };
    // Set on every attempt, as the setting's change may run again.
    let late: ReturnType<typeof refusal> = null;
    const added = await this.settings.change<unknown>(
      PROVIDERS_SETTING,
      (current) => {
        const providers = this.parse(current);
        late = refusal(providers);
        return late ? null : [...providers, provider];
      },
      by,
    );
    return added ? { provider } : (late ?? { error: 'provider_exists' });
  }

  /** Changes the given fields of a provider (see {@link ProviderFields}); refused if another connection has one of the domains. */
  async update(id: string, fields: ProviderFields, by: string | null): Promise<{ provider: StoredProvider } | { error: 'provider_not_found' } | DomainTaken> {
    const secret = fields.clientSecret === undefined ? undefined : fields.clientSecret === null ? null : await this.encrypt(fields.clientSecret);
    let updated: StoredProvider | undefined;
    let taken: ReturnType<typeof domainTaken>;
    await this.settings.change<unknown>(
      PROVIDERS_SETTING,
      (current) => {
        const providers = this.parse(current);
        const found = providers.find((p) => p.id === id);
        // Set on every attempt: a retry may find the provider gone.
        updated = undefined;
        taken = domainTaken(providers, id, fields.domains ?? []);
        if (!found || taken) return null;
        updated = {
          ...found,
          ...(fields.name === undefined ? {} : { name: fields.name }),
          ...(fields.clientId === undefined ? {} : { clientId: fields.clientId }),
          ...(secret === undefined ? {} : { secret }),
          ...(fields.scopes === undefined ? {} : { scopes: fields.scopes }),
          ...(fields.trustEmail === undefined ? {} : { trustEmail: fields.trustEmail }),
          // Only a connection's: one that was removed and added again as another provider meanwhile doesn't become one.
          ...(fields.domains === undefined || !isConnection(found) ? {} : { domains: fields.domains }),
          ...(fields.signUp === undefined || !isConnection(found) ? {} : { signUp: fields.signUp }),
          ...(fields.tenant === undefined ? {} : { tenant: fields.tenant }),
          ...(fields.teamId === undefined ? {} : { teamId: fields.teamId }),
          ...(fields.keyId === undefined ? {} : { keyId: fields.keyId }),
          ...(fields.bundleIds === undefined ? {} : { bundleIds: fields.bundleIds }),
          updatedAt: Date.now(),
        };
        return providers.map((p) => (p.id === id ? updated! : p));
      },
      by,
    );
    return taken ? { error: 'domain_taken', ...(taken as { id: string; domain: string }) } : updated ? { provider: updated } : { error: 'provider_not_found' };
  }

  /**
   * Binds the id of an OpenID Connect provider to its issuer for good (see {@link PROVIDER_ISSUERS_SETTING}),
   * unless it is bound already. Resolves to the issuer the id is bound to.
   */
  private async bindIssuer(id: string, issuer: string, by: string | null): Promise<string> {
    let bound = issuer;
    await this.settings.change<unknown>(
      PROVIDER_ISSUERS_SETTING,
      (current) => {
        const known: Record<string, unknown> = current && typeof current === 'object' && !Array.isArray(current) ? (current as Record<string, unknown>) : {};
        const earlier = known[id];
        bound = typeof earlier === 'string' ? earlier : issuer;
        return typeof earlier === 'string' ? null : { ...known, [id]: issuer };
      },
      by,
    );
    return bound;
  }

  /**
   * Removes a provider. Its users' accounts stay, so adding it again brings their sign-ins back; an OpenID
   * Connect provider's id comes back only with its issuer.
   */
  async remove(id: string, by: string | null): Promise<{ provider: StoredProvider } | { error: 'provider_not_found' }> {
    let removed: StoredProvider | undefined;
    await this.settings.change<unknown>(
      PROVIDERS_SETTING,
      (current) => {
        const providers = this.parse(current);
        removed = providers.find((p) => p.id === id);
        return removed ? providers.filter((p) => p.id !== id) : null;
      },
      by,
    );
    return removed ? { provider: removed } : { error: 'provider_not_found' };
  }

  /**
   * The provider's client secret in plain text; null without one, or when no key of the key service opens it
   * any more (it was encrypted with a key that is gone: an admin sets it again).
   */
  async clientSecret(provider: StoredProvider): Promise<string | null> {
    if (!provider.secret) return null;
    const opened = await this.keys.decrypt('provider-secret', provider.secret);
    if (!opened) {
      console.error(`[madauth] The client secret of the provider "${provider.id}" can't be decrypted (was its key removed?): an admin sets it again.`);
      return null;
    }
    const plaintext = Buffer.from(opened.plaintext).toString();
    // Encrypted with an older key: moved to the newest, if nobody changed it meanwhile.
    if (!opened.current) await this.reencrypt(provider, plaintext);
    return plaintext;
  }

  private async encrypt(secret: string): Promise<string> {
    return this.keys.encrypt('provider-secret', Buffer.from(secret));
  }

  private async reencrypt(provider: StoredProvider, plaintext: string): Promise<void> {
    const secret = await this.encrypt(plaintext);
    await this.settings.change<unknown>(
      PROVIDERS_SETTING,
      (current) => {
        const providers = this.parse(current);
        return providers.some((p) => p.id === provider.id && p.secret === provider.secret)
          ? providers.map((p) => (p.id === provider.id ? { ...p, secret } : p))
          : null;
      },
      null,
    );
  }
}

/** The kinds madAuth before 0.7 had, from environment variables. */
const IMPORTED_KINDS = ['google', 'github'] as const;

/** Where a provider of madAuth before 0.7 came from: its environment variables. */
const VARIABLES: Record<(typeof IMPORTED_KINDS)[number], string> = {
  google: 'GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET',
  github: 'GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET',
};

/**
 * Google and GitHub as madAuth before 0.7 had them, from environment variables (MadauthConfig's `google` and
 * `github`): each becomes a provider in the store once, when the store has none of its kind, and is ignored
 * when it has one, which admins manage. Either way the log says to remove the variables.
 */
export async function importProviders(
  providers: Providers,
  configured: { google?: { clientId: string; clientSecret?: string }; github?: { clientId: string; clientSecret: string } },
): Promise<void> {
  const stored = await providers.list();
  for (const kind of IMPORTED_KINDS) {
    const from = configured[kind];
    if (!from) continue;
    const name = DEFAULT_NAMES[kind];
    if (stored.some((p) => p.id === kind)) {
      console.warn(`[madauth] ${VARIABLES[kind]} are ignored: the store has a ${name} provider, which admins manage (see "Providers" in docs/server.md). Remove the variables.`);
      continue;
    }
    // Another instance may import it at the same moment: then it is there, and nothing is to say.
    const added = await providers.add(kind, kind, { clientId: from.clientId, ...(from.clientSecret ? { clientSecret: from.clientSecret } : {}) }, null);
    if ('provider' in added) {
      console.warn(`[madauth] ${VARIABLES[kind]} are now the ${name} provider in the store, which admins manage (see "Providers" in docs/server.md): remove the variables.`);
    }
  }
}

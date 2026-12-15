// madAuth as an OpenID Connect provider: the applications (clients) admins register, the authorization codes
// and the refresh tokens. The endpoints are in routes/oidc-endpoints.ts; see "OpenID Connect provider" in docs/server.md.
import { createHash, randomBytes } from 'node:crypto';
import type { KeyService } from './key-service.js';
import { RSA_SIGNING_ALG, SIGNING_ALG, type SigningAlg } from './keys.js';
import { safeEqual } from './password.js';
import type { Row, StoreAdapter } from './store/schema.js';

/** How long an authorization code works: the client exchanges it right after the redirect. */
export const CODE_TTL_MS = 2 * 60 * 1000;

/** How long an access token works (seconds). */
export const ACCESS_TOKEN_TTL_S = 15 * 60;

/** How long an ID token counts (seconds); the client checks it once, right after it got it. */
export const ID_TOKEN_TTL_S = 60 * 60;

/** How long a refresh token works after its last use: every use gives a new one, for another 30 days. */
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * How long the refresh token used last may come again and gets the same new token: the answer got lost, or two
 * processes of the client refreshed at once. After that, or once the new token was used, it ends the chain.
 */
export const REFRESH_TOKEN_GRACE_MS = 60 * 1000;

/**
 * The scopes madAuth knows; a client asks for `openid` and any of the others, and unknown ones are left out.
 * `offline_access` gives a refresh token.
 */
export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

/** How long a native app's nonce for the token exchange works: Google's sign-in happens meanwhile. */
export const EXCHANGE_NONCE_TTL_MS = 5 * 60 * 1000;

/** How long a device's user code works (RFC 8628): the user types it on another device meanwhile. */
export const DEVICE_CODE_TTL_MS = 10 * 60 * 1000;

/** How often a device may poll for its tokens (seconds); faster, it is told to slow down. */
export const DEVICE_POLL_INTERVAL_S = 5;

/** How many wrong device codes a user may type within {@link WRONG_DEVICE_CODES_WINDOW_MS} before the lookup waits. */
export const MAX_WRONG_DEVICE_CODES = 5;
export const WRONG_DEVICE_CODES_WINDOW_MS = 10 * 60 * 1000;

/** The letters of a user code: no vowels (no words), none that look alike (RFC 8628, section 6.1). */
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';
const USER_CODE_LENGTH = 8;

/** A user code as stored and compared (`BCDFGHJK`), from what the user typed in any case, with dashes or spaces; null if it can't be one. */
export function normalizeUserCode(typed: unknown): string | null {
  if (typeof typed !== 'string') return null;
  const code = typed.replace(/[\s-]/g, '').toUpperCase();
  return code.length === USER_CODE_LENGTH && [...code].every((char) => USER_CODE_ALPHABET.includes(char)) ? code : null;
}

/** A user code as shown: `BCDF-GHJK`. */
export const formatUserCode = (code: string): string => `${code.slice(0, 4)}-${code.slice(4)}`;

const newUserCode = (): string => {
  const bytes = randomBytes(USER_CODE_LENGTH);
  return [...bytes].map((byte) => USER_CODE_ALPHABET[byte % USER_CODE_ALPHABET.length]).join('');
};

/** The most redirect URIs a client can have, of each kind. */
export const MAX_REDIRECT_URIS = 20;

/** The longest name of a client. */
export const MAX_CLIENT_NAME = 64;

const sha256 = (value: string): string => createHash('sha256').update(value).digest('base64url');

/** A client as stored: the SHA-256 of its secret, never the secret itself. */
export interface StoredClient {
  /** The client ID (`mc_…`), which the client sends. */
  id: string;
  name: string;
  /** The SHA-256 of its secret (base64url); null for a public client (a native or browser app), which proves itself with PKCE alone. */
  secretHash: string | null;
  /** Where the client may be sent back to after the sign-in, as JSON. */
  redirectUris: string;
  /** Where the client may be sent back to after it signed the user out, as JSON. */
  postLogoutRedirectUris: string;
  createdAt: number;
  updatedAt: number;
  updatedBy: string | null;
  /** Whether it may use the device authorization grant; null in records from before schema version 13: no. */
  deviceFlow: boolean | null;
  /** Whether it may exchange a Google ID token for tokens; null in records from before schema version 14: no. */
  tokenExchange: boolean | null;
  /** The algorithm of its ID tokens (`RS256` for a client that can't verify ES256); null in records from before schema version 15, and by default: ES256. */
  idTokenAlg: string | null;
}

/** The algorithm a client's ID tokens are signed with: ES256 unless the admin chose RS256. */
export const idTokenAlgOf = (client: Pick<StoredClient, 'idTokenAlg'>): SigningAlg => (client.idTokenAlg === RSA_SIGNING_ALG ? RSA_SIGNING_ALG : SIGNING_ALG);

/** A client as the admin API answers it: never its secret. */
export interface ClientInfo {
  id: string;
  name: string;
  /** Without a secret: a native or browser app. */
  public: boolean;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  /** Whether it may use the device authorization grant (RFC 8628). */
  deviceFlow: boolean;
  /** Whether it may exchange a Google ID token it obtained itself for tokens (RFC 8693): a native app. */
  tokenExchange: boolean;
  /** The algorithm its ID tokens are signed with (OpenID Connect's `id_token_signed_response_alg`): `ES256`, or `RS256` for a client that can't verify ES256. */
  idTokenAlg: SigningAlg;
  createdAt: number;
  updatedAt: number;
}

const urisOf = (json: string): string[] => {
  const list: unknown = JSON.parse(json);
  return Array.isArray(list) ? list.filter((uri): uri is string => typeof uri === 'string') : [];
};

export const clientInfo = (client: StoredClient): ClientInfo => ({
  id: client.id,
  name: client.name,
  public: client.secretHash === null,
  redirectUris: urisOf(client.redirectUris),
  postLogoutRedirectUris: urisOf(client.postLogoutRedirectUris),
  deviceFlow: client.deviceFlow === true,
  tokenExchange: client.tokenExchange === true,
  idTokenAlg: idTokenAlgOf(client),
  createdAt: client.createdAt,
  updatedAt: client.updatedAt,
});

/** The hosts that are this computer, whose redirect URIs match with any port (RFC 8252, section 7.3). */
const LOOPBACK_HOSTS = ['127.0.0.1', '[::1]', 'localhost'];
/** Schemes a browser runs instead of opening: never a redirect URI. */
const FORBIDDEN_SCHEMES = ['javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:'];

const isLoopback = (url: URL): boolean => url.protocol === 'http:' && LOOPBACK_HOSTS.includes(url.hostname);

/**
 * Why `value` can't be a redirect URI, or null if it can: an absolute URL without a fragment, either https, http
 * on this computer (`http://127.0.0.1`, `http://[::1]` or `http://localhost`, any port), or an app's own scheme
 * (`vscode://…`, `com.example.app:/callback`).
 */
export function redirectUriProblem(value: unknown): string | null {
  if (typeof value !== 'string' || !URL.canParse(value)) return 'must be an absolute URL';
  const url = new URL(value);
  if (value.includes('#')) return 'must not have a fragment (#)';
  if (FORBIDDEN_SCHEMES.includes(url.protocol)) return `can't use the scheme ${url.protocol}`;
  if (url.protocol === 'http:' && !isLoopback(url)) return 'must use https, except on 127.0.0.1, [::1] or localhost';
  return null;
}

/**
 * Whether a redirect URI a client sent is one of those registered: the same string, or, for one on this computer,
 * the same but for the port (RFC 8252: a native app listens on whichever port is free).
 */
export function matchesRedirectUri(registered: readonly string[], sent: string): boolean {
  if (registered.includes(sent)) return true;
  if (!URL.canParse(sent)) return false;
  const url = new URL(sent);
  if (!isLoopback(url)) return false;
  const withoutPort = (u: URL) => `${u.protocol}//${u.hostname}${u.pathname}${u.search}`;
  return registered.some((uri) => URL.canParse(uri) && isLoopback(new URL(uri)) && withoutPort(new URL(uri)) === withoutPort(url));
}

/** What an admin sets of a client; left out: kept as it is. */
export interface ClientFields {
  name?: string;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  deviceFlow?: boolean;
  tokenExchange?: boolean;
  idTokenAlg?: SigningAlg;
}

/** A list of redirect URIs as the admin API takes it, or why it isn't one. */
function parseUris(value: unknown, field: string): string[] | { error: string } {
  if (!Array.isArray(value) || value.length > MAX_REDIRECT_URIS) return { error: `${field} must be a list of at most ${MAX_REDIRECT_URIS} URIs.` };
  for (const uri of value) {
    const problem = redirectUriProblem(uri);
    if (problem) return { error: `${field}: ${JSON.stringify(uri)} ${problem}.` };
  }
  return [...new Set(value as string[])];
}

/**
 * The fields of a client as the admin API takes them, or the error to answer. A new client (`isNew`) needs a name
 * and at least one redirect URI.
 */
export function parseClientFields(data: Record<string, unknown>, isNew: boolean): ClientFields | { error: 'invalid_client'; message: string } {
  const invalid = (message: string) => ({ error: 'invalid_client' as const, message });
  const fields: ClientFields = {};
  if (data.name !== undefined || isNew) {
    if (typeof data.name !== 'string' || !data.name.trim() || data.name.length > MAX_CLIENT_NAME) return invalid(`name must be a text of 1 to ${MAX_CLIENT_NAME} characters.`);
    fields.name = data.name.trim();
  }
  if (data.redirectUris !== undefined || isNew) {
    const uris = parseUris(data.redirectUris, 'redirectUris');
    if ('error' in uris) return invalid(uris.error);
    if (!uris.length) return invalid('redirectUris must list at least one URI.');
    fields.redirectUris = uris;
  }
  if (data.postLogoutRedirectUris !== undefined) {
    const uris = parseUris(data.postLogoutRedirectUris, 'postLogoutRedirectUris');
    if ('error' in uris) return invalid(uris.error);
    fields.postLogoutRedirectUris = uris;
  }
  for (const flag of ['deviceFlow', 'tokenExchange'] as const) {
    if (data[flag] === undefined) continue;
    if (typeof data[flag] !== 'boolean') return invalid(`${flag} must be true or false.`);
    fields[flag] = data[flag];
  }
  if (data.idTokenAlg !== undefined) {
    if (data.idTokenAlg !== SIGNING_ALG && data.idTokenAlg !== RSA_SIGNING_ALG) return invalid(`idTokenAlg must be ${SIGNING_ALG} or ${RSA_SIGNING_ALG}.`);
    fields.idTokenAlg = data.idTokenAlg;
  }
  return fields;
}

/** A device's pending sign-in as stored, see `oidcDeviceCode` in the schema. */
export interface StoredDeviceCode {
  id: string;
  userCode: string;
  clientId: string;
  scope: string;
  status: 'pending' | 'approved' | 'denied';
  userId: string | null;
  authTime: number | null;
  amr: string | null;
  sessionVersion: number | null;
  createdAt: number;
  expiresAt: number;
  lastPolledAt: number;
}

/** An authorization code as stored: `id` is the code's SHA-256. */
export interface StoredCode {
  id: string;
  clientId: string;
  userId: string;
  redirectUri: string;
  /** The scopes granted, separated by spaces. */
  scope: string;
  nonce: string | null;
  /** The PKCE challenge (S256). */
  codeChallenge: string;
  /** When the user signed in, in seconds since 1970. */
  authTime: number;
  /** How the user signed in, separated by spaces. */
  amr: string;
  /** The user's session version at the sign-in: a password reset or a sign-in reset ends what came of it. */
  sessionVersion: number;
  expiresAt: number;
  /** The resource (RFC 8707) the access tokens are for, their `aud`; null (or absent, before schema version 18): the client's ID. */
  resource: string | null;
}

/** A chain of refresh tokens: `hash` is the SHA-256 of its newest token's secret; each use replaces it. */
export interface StoredRefreshToken {
  /** The chain's id, the first part of each of its tokens. */
  id: string;
  hash: string;
  clientId: string;
  userId: string;
  scope: string;
  authTime: number;
  amr: string;
  sessionVersion: number;
  createdAt: number;
  /** 30 days after its last use. */
  expiresAt: number;
  lastUsedAt: number;
  /** The resource (RFC 8707) the access tokens are for, their `aud`; null (or absent, before schema version 18): the client's ID. */
  resource: string | null;
}

/** What a sign-in grants a client, carried from the code to the refresh tokens. */
export type Grant = Pick<StoredCode, 'clientId' | 'userId' | 'scope' | 'authTime' | 'amr' | 'sessionVersion' | 'resource'>;

/**
 * What using a refresh token came to: the chain with its new token, or why there is none. `reused`: an old token
 * came, which ended the chain, `sinceLastUseMs` after the chain got its newest token.
 */
export type RefreshResult =
  | { chain: StoredRefreshToken; token: string }
  | { error: 'unknown' }
  | { error: 'expired'; userId: string }
  | { error: 'reused'; userId: string; sinceLastUseMs: number };

const refreshTokenOf = (id: string, secret: string) => `${id}.${secret}`;

/**
 * What the secret after `secret` in the chain `id` is the keyed hash of. So the same token gives the same next one,
 * which needs no storing (the store has hashes only) and which nobody can compute without the hash key. The label
 * keeps it apart from the codes that are hashed with the same key (password.ts).
 */
const nextSecretInput = (id: string, secret: string) => Buffer.from(`madauth refresh token:${id}:${secret}`);

/** The grant of a code or a chain, without the rest of the record. */
const grantOf = ({ clientId, userId, scope, authTime, amr, sessionVersion, resource }: Grant): Grant => ({ clientId, userId, scope, authTime, amr, sessionVersion, resource: resource ?? null });

export class OidcClients {
  /** `keys` make the refresh tokens' successors (see {@link useRefreshToken}). */
  constructor(
    private readonly store: StoreAdapter,
    private readonly keys: KeyService,
  ) {}

  /** Every client, oldest first. */
  async list(): Promise<StoredClient[]> {
    const clients: StoredClient[] = [];
    for (let after: string | undefined; ; ) {
      const page = (await this.store.scan('oidcClient', { after, limit: 100 })) as unknown as StoredClient[];
      clients.push(...page);
      if (page.length < 100) break;
      after = page.at(-1)!.id;
    }
    return clients.sort((a, b) => a.createdAt - b.createdAt);
  }

  async find(id: string): Promise<StoredClient | null> {
    return (await this.store.findOne('oidcClient', { id })) as StoredClient | null;
  }

  /** Registers a client. Resolves to it and its secret, which only this answer ever shows; null for a public client. */
  async add(fields: Required<Pick<ClientFields, 'name' | 'redirectUris'>> & ClientFields, isPublic: boolean, by: string): Promise<{ client: StoredClient; secret: string | null }> {
    const secret = isPublic ? null : newSecret();
    const now = Date.now();
    const client: StoredClient = {
      id: `mc_${randomBytes(16).toString('base64url')}`,
      name: fields.name,
      secretHash: secret && sha256(secret),
      redirectUris: JSON.stringify(fields.redirectUris),
      postLogoutRedirectUris: JSON.stringify(fields.postLogoutRedirectUris ?? []),
      createdAt: now,
      updatedAt: now,
      updatedBy: by,
      deviceFlow: fields.deviceFlow ?? false,
      tokenExchange: fields.tokenExchange ?? false,
      idTokenAlg: fields.idTokenAlg ?? SIGNING_ALG,
    };
    await this.store.create('oidcClient', client as unknown as Row);
    return { client, secret };
  }

  /**
   * Changes a client; `newSecret` replaces a confidential client's secret, so the old one stops working at once.
   * Resolves to the client and the new secret, or null if there is no such client (any more).
   */
  async update(id: string, fields: ClientFields, newSecretWanted: boolean, by: string): Promise<{ client: StoredClient; secret: string | null } | null> {
    const current = await this.find(id);
    if (!current) return null;
    const secret = newSecretWanted && current.secretHash !== null ? newSecret() : null;
    const patch: Partial<StoredClient> = {
      ...(fields.name !== undefined ? { name: fields.name } : {}),
      ...(fields.redirectUris ? { redirectUris: JSON.stringify(fields.redirectUris) } : {}),
      ...(fields.postLogoutRedirectUris ? { postLogoutRedirectUris: JSON.stringify(fields.postLogoutRedirectUris) } : {}),
      ...(fields.deviceFlow !== undefined ? { deviceFlow: fields.deviceFlow } : {}),
      ...(fields.tokenExchange !== undefined ? { tokenExchange: fields.tokenExchange } : {}),
      ...(fields.idTokenAlg !== undefined ? { idTokenAlg: fields.idTokenAlg } : {}),
      ...(secret ? { secretHash: sha256(secret) } : {}),
      updatedAt: Date.now(),
      updatedBy: by,
    };
    if ((await this.store.update('oidcClient', { id }, patch as Row)) !== 1) return null;
    return { client: { ...current, ...patch }, secret };
  }

  /**
   * Removes a client and ends its refresh tokens. Its pending device sign-ins stay until they expire (ten minutes):
   * the token endpoint no longer knows the client, so nothing comes of them. Resolves to the client, or null if
   * there is no such client (any more).
   */
  async remove(id: string): Promise<StoredClient | null> {
    const client = await this.find(id);
    if (!client || (await this.store.delete('oidcClient', { id })) !== 1) return null;
    await this.store.delete('oidcRefreshToken', { clientId: id });
    return client;
  }

  // --- The token exchange (RFC 8693): the nonce a native app puts into Google's sign-in ---

  /** A nonce for the client, which works once within {@link EXCHANGE_NONCE_TTL_MS}. Removes the client's expired ones first. */
  async issueNonce(clientId: string): Promise<string> {
    const now = Date.now();
    const stale = (await this.store.findMany('oidcNonce', { clientId })) as unknown as { id: string; expiresAt: number }[];
    await Promise.all(stale.filter((n) => n.expiresAt <= now).map((n) => this.store.delete('oidcNonce', { id: n.id })));
    const nonce = randomBytes(32).toString('base64url');
    await this.store.create('oidcNonce', { id: sha256(nonce), clientId, expiresAt: now + EXCHANGE_NONCE_TTL_MS });
    return nonce;
  }

  /** Uses up a nonce of `clientId`: true if it was theirs, unexpired and unused. Each nonce works once. */
  async useNonce(nonce: string, clientId: string): Promise<boolean> {
    const id = sha256(nonce);
    const record = (await this.store.findOne('oidcNonce', { id })) as { clientId: string; expiresAt: number } | null;
    if (!record || record.clientId !== clientId || (await this.store.delete('oidcNonce', { id })) !== 1) return false;
    return record.expiresAt > Date.now();
  }

  // --- The device authorization grant (RFC 8628) ---

  /** Starts a device's sign-in: the device code it polls with, and the user code the user types. Removes the client's sign-ins that expired first. */
  async startDevice(clientId: string, scope: string): Promise<{ deviceCode: string; userCode: string; expiresAt: number }> {
    const now = Date.now();
    // Abandoned ones (never polled again, never looked up) would stay forever otherwise.
    const stale = (await this.store.findMany('oidcDeviceCode', { clientId })) as unknown as StoredDeviceCode[];
    await Promise.all(stale.filter((d) => d.expiresAt <= now).map((d) => this.store.delete('oidcDeviceCode', { id: d.id })));
    const deviceCode = randomBytes(32).toString('base64url');
    const record: StoredDeviceCode = {
      id: sha256(deviceCode),
      userCode: '',
      clientId,
      scope,
      status: 'pending',
      userId: null,
      authTime: null,
      amr: null,
      sessionVersion: null,
      createdAt: now,
      expiresAt: now + DEVICE_CODE_TTL_MS,
      lastPolledAt: 0,
    };
    // A user code in use (34 bits: next to never) gets another try.
    for (let attempt = 0; attempt < 3; attempt++) {
      record.userCode = newUserCode();
      if (await this.store.create('oidcDeviceCode', record as unknown as Row)) return { deviceCode, userCode: record.userCode, expiresAt: record.expiresAt };
    }
    throw new Error('Could not find a free user code.');
  }

  /**
   * The pending sign-in with this user code, bound to the user who looked it up: from then on only they can
   * approve or deny it. Null if there is none that is pending and unexpired, or someone else looked it up.
   */
  async lookupDevice(userCode: string, userId: string): Promise<StoredDeviceCode | null> {
    const record = (await this.store.findOne('oidcDeviceCode', { userCode })) as StoredDeviceCode | null;
    if (!record || record.status !== 'pending' || record.expiresAt <= Date.now()) return null;
    if (record.userId === userId) return record;
    if (record.userId !== null) return null;
    // Whoever binds it first keeps it.
    if ((await this.store.update('oidcDeviceCode', { id: record.id, userId: null }, { userId })) !== 1) return null;
    return { ...record, userId };
  }

  /**
   * Approves or denies the pending sign-in with this user code, by the user it is bound to, with how they signed
   * in. Resolves to false if it isn't theirs, isn't pending (any more) or expired.
   */
  async decideDevice(userCode: string, userId: string, decision: 'approved' | 'denied', signIn: { authTime: number; amr: string; sessionVersion: number }): Promise<boolean> {
    const record = (await this.store.findOne('oidcDeviceCode', { userCode })) as StoredDeviceCode | null;
    if (!record || record.userId !== userId || record.status !== 'pending' || record.expiresAt <= Date.now()) return false;
    const patch = decision === 'approved' ? { status: decision, ...signIn } : { status: decision };
    return (await this.store.update('oidcDeviceCode', { id: record.id, status: 'pending' }, patch)) === 1;
  }

  /**
   * A device's poll with its device code: its tokens' grant once the user approved, else why not yet (RFC 8628,
   * section 3.5). A sign-in that is over (approved and taken, denied, expired) goes with the answer.
   */
  async pollDevice(deviceCode: string, clientId: string): Promise<{ grant: Grant } | { error: 'invalid_grant' | 'authorization_pending' | 'slow_down' | 'expired_token' | 'access_denied' }> {
    const id = sha256(deviceCode);
    const record = (await this.store.findOne('oidcDeviceCode', { id })) as StoredDeviceCode | null;
    if (!record || record.clientId !== clientId) return { error: 'invalid_grant' };
    const now = Date.now();
    if (record.expiresAt <= now) {
      await this.store.delete('oidcDeviceCode', { id });
      return { error: 'expired_token' };
    }
    // A poll that comes too soon doesn't count as one: the next one on time is answered.
    if (now - record.lastPolledAt < DEVICE_POLL_INTERVAL_S * 1000) return { error: 'slow_down' };
    await this.store.update('oidcDeviceCode', { id }, { lastPolledAt: now });
    if (record.status === 'pending') return { error: 'authorization_pending' };
    // Over either way: only one poll gets the tokens.
    if ((await this.store.delete('oidcDeviceCode', { id })) !== 1) return { error: 'invalid_grant' };
    if (record.status !== 'approved' || record.userId === null || record.authTime === null || record.amr === null || record.sessionVersion === null) {
      return { error: 'access_denied' };
    }
    return { grant: { clientId, userId: record.userId, scope: record.scope, authTime: record.authTime, amr: record.amr, sessionVersion: record.sessionVersion, resource: null } };
  }

  /** Whether `secret` is the client's secret. A public client has none, so nothing matches. */
  checkSecret(client: StoredClient, secret: string): boolean {
    return client.secretHash !== null && safeEqual(sha256(secret), client.secretHash);
  }

  /** Issues an authorization code for a sign-in. Removes the user's codes that are of no use any more first. */
  async issueCode(grant: Grant, request: { redirectUri: string; nonce: string | null; codeChallenge: string }): Promise<string> {
    await this.dropUseless('oidcCode', grant);
    const code = randomBytes(32).toString('base64url');
    const stored: StoredCode = { id: sha256(code), ...grantOf(grant), ...request, expiresAt: Date.now() + CODE_TTL_MS };
    await this.store.create('oidcCode', stored as unknown as Row);
    return code;
  }

  /**
   * Uses up a code of `clientId`: resolves to what it grants, or null if it is unknown, another client's, expired or
   * used already. Each code works once; another client can't use it up.
   */
  async useCode(code: string, clientId: string): Promise<StoredCode | null> {
    const id = sha256(code);
    const stored = (await this.store.findOne('oidcCode', { id })) as StoredCode | null;
    if (!stored || stored.clientId !== clientId || (await this.store.delete('oidcCode', { id })) !== 1) return null;
    return stored.expiresAt > Date.now() ? stored : null;
  }

  /** Starts a chain of refresh tokens for a grant. Removes the user's chains that are of no use any more first. Resolves to its first token. */
  async startRefreshChain(grant: Grant): Promise<string> {
    await this.dropUseless('oidcRefreshToken', grant);
    const secret = randomBytes(32).toString('base64url');
    const now = Date.now();
    const chain: StoredRefreshToken = {
      id: `rt_${randomBytes(16).toString('base64url')}`,
      hash: sha256(secret),
      ...grantOf(grant),
      createdAt: now,
      expiresAt: now + REFRESH_TOKEN_TTL_MS,
      lastUsedAt: now,
    };
    await this.store.create('oidcRefreshToken', chain as unknown as Row);
    return refreshTokenOf(chain.id, secret);
  }

  /**
   * Uses a refresh token of `clientId`: its chain gets a new token, for another 30 days, and the token used stops
   * working. If it comes again within {@link REFRESH_TOKEN_GRACE_MS} and the new token wasn't used yet, the answer is
   * that same new token. Any other token that was used before ends its whole chain: whoever holds the newest one
   * (the client, or whoever took it) must sign in again (RFC 9700, section 4.14.2).
   */
  async useRefreshToken(token: string, clientId: string): Promise<RefreshResult> {
    const [id, secret, ...rest] = token.split('.');
    if (!id || !secret || rest.length) return { error: 'unknown' };
    const chain = await this.findChain(id, clientId);
    if (!chain) return { error: 'unknown' };
    const now = Date.now();
    if (!safeEqual(sha256(secret), chain.hash)) return this.useAgain(chain, secret);
    if (chain.expiresAt <= now) {
      await this.endRefreshChain(id);
      return { error: 'expired', userId: chain.userId };
    }
    const next = Buffer.from(await this.keys.mac(nextSecretInput(id, secret))).toString('base64url');
    const patch = { hash: sha256(next), expiresAt: now + REFRESH_TOKEN_TTL_MS, lastUsedAt: now };
    // Only if no other request used the token meanwhile: then that one gave it its successor.
    if ((await this.store.update('oidcRefreshToken', { id, hash: chain.hash }, patch)) !== 1) {
      const changed = await this.findChain(id, clientId);
      return changed ? this.useAgain(changed, secret) : { error: 'unknown' };
    }
    return { chain: { ...chain, ...patch }, token: refreshTokenOf(id, next) };
  }

  private async findChain(id: string, clientId: string): Promise<StoredRefreshToken | null> {
    const chain = (await this.store.findOne('oidcRefreshToken', { id })) as StoredRefreshToken | null;
    return chain && chain.clientId === clientId ? chain : null;
  }

  /** A token that isn't the chain's newest: the newest again if it came right after this one, else the end of the chain. */
  private async useAgain(chain: StoredRefreshToken, secret: string): Promise<RefreshResult> {
    const sinceLastUseMs = Date.now() - chain.lastUsedAt;
    if (sinceLastUseMs <= REFRESH_TOKEN_GRACE_MS) {
      // With every hash key: the newest may have changed since.
      const successors = (await this.keys.macs(nextSecretInput(chain.id, secret))).map((mac) => Buffer.from(mac).toString('base64url'));
      const newest = successors.find((successor) => safeEqual(sha256(successor), chain.hash));
      if (newest) return { chain, token: refreshTokenOf(chain.id, newest) };
    }
    await this.endRefreshChain(chain.id);
    return { error: 'reused', userId: chain.userId, sinceLastUseMs };
  }

  /** Ends a chain, e.g. one whose user's sessions ended. */
  async endRefreshChain(id: string): Promise<void> {
    await this.store.delete('oidcRefreshToken', { id });
  }

  /** Ends the refresh tokens a client has of a user, e.g. when the client signs the user out. */
  async endRefreshChains(userId: string, clientId: string): Promise<void> {
    await this.store.delete('oidcRefreshToken', { userId, clientId });
  }

  /**
   * Deletes the records of one model of the grant's user that are of no use any more: expired, or from before their
   * sessions ended (a password reset or change), which the session version of `grant`, the user's of now, tells.
   */
  private async dropUseless(model: 'oidcCode' | 'oidcRefreshToken', { userId, sessionVersion }: Grant): Promise<void> {
    const now = Date.now();
    const records = (await this.store.findMany(model, { userId })) as unknown as { id: string; expiresAt: number; sessionVersion: number }[];
    const useless = records.filter((r) => r.expiresAt <= now || r.sessionVersion !== sessionVersion);
    await Promise.all(useless.map((r) => this.store.delete(model, { id: r.id })));
  }
}

/** A new client secret: recognisable by its start, e.g. by secret scanning. */
const newSecret = (): string => `mcs_${randomBytes(32).toString('base64url')}`;

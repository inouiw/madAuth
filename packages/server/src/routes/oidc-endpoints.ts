// madAuth as an OpenID Connect provider: discovery, the authorization code flow with PKCE, refresh tokens, the
// user info and the sign-out of a client (RP-initiated logout). Other applications sign their users in with madAuth
// like with Keycloak or Auth0; the sign-in itself happens on the app's login page, with madAuth's dialog. The
// clients are registered through the admin API (app.ts). See "OpenID Connect provider" in docs/server.md.
import { createHash } from 'node:crypto';
import type { Context, Hono } from 'hono';
import { decodeJwt, type JWTPayload } from 'jose';
import { APPLE_ENDPOINTS, appleProfile, appleUserName, exchangeAppleCode, isAppleToken, verifyAppleIdToken } from '../apple.js';
import { verifyGoogleIdToken } from '../google.js';
import { providerOf, type StoredProvider } from '../providers.js';
import { appleAccountKey } from '../users.js';
import { localeOf } from '../webhooks.js';
import { appleCredentialsOf, asAppleProvider, encryptAppleGrant } from './apple.js';
import { GOOGLE, toProfile } from './google.js';
import { resolveProviderUser, type ProviderProfile } from './oauth.js';
import type { AppContext } from '../app.js';
import { claimsFromJson } from '../claims.js';
import {
  ACCESS_TOKEN_TTL_S,
  DEVICE_CODE_TTL_MS,
  EXCHANGE_NONCE_TTL_MS,
  DEVICE_POLL_INTERVAL_S,
  ID_TOKEN_TTL_S,
  MAX_WRONG_DEVICE_CODES,
  OIDC_SCOPES,
  WRONG_DEVICE_CODES_WINDOW_MS,
  clientInfo,
  formatUserCode,
  idTokenAlgOf,
  matchesRedirectUri,
  normalizeUserCode,
  type Grant,
  type OidcClients,
  type StoredClient,
} from '../oidc-clients.js';
import { body, error, noSession, reauthRequired } from './helpers.js';
import { RSA_SIGNING_ALG, SIGNING_ALG, type SigningAlg } from '../keys.js';
import { parseLoginUrl } from '../settings.js';
import { canSign, randomString, readToken, signToken } from '../tokens.js';
import { bearerTokenOf } from '../user.js';
import type { StoredUser } from '../users.js';
import { mayHold, type ScopeCatalog } from '../api-keys.js';
import type { Connections } from '../connections.js';
import {
  ALWAYS_ALLOWED_SCOPES,
  THIRD_PARTY_CLIENTS_SETTING,
  clientIdUrlProblem,
  isUrlClientId,
  scopesSupported,
  storedThirdPartyClients,
  type ClientMetadataDocuments,
  type ThirdPartyClients,
} from '../third-party-clients.js';

/** Where the endpoints are: under `/auth`, which the app's origin passes on to madAuth like the rest. */
export const OIDC_PATH = '/auth/oidc/';

/** `typ` of the access tokens (RFC 9068), so no other token of madAuth's counts as one. */
export const ACCESS_TOKEN_TYP = 'at+jwt';

/** `typ` of the ID tokens: what OpenID Connect clients expect. */
export const ID_TOKEN_TYP = 'JWT';

/**
 * Query parameter of the app's login page: where to go back to once the user signed in, the authorization request
 * that sent them there (`<issuer>/auth/oidc/authorize?…`).
 */
export const LOGIN_RETURN_PARAM = 'madauth_return';

/**
 * Query parameter of the app's login page with a device's user code (`verification_uri_complete`, e.g. from a QR
 * code): the page opens the approval with it, so the user needn't type it.
 */
export const DEVICE_CODE_PARAM = 'madauth_device';

/** Query parameter of the app's consent page: the id of the authorization that waits for the user's consent (`az_…`). */
export const CONSENT_PARAM = 'madauth_consent';

/**
 * How recently a user must have signed in to consent to a third-party client: a connection outlives the session, like
 * an API key, so a session someone took over must not be able to connect their own chat app. An authorization that
 * needs consent sends an older sign-in to the login page first.
 */
export const CONSENT_SIGN_IN_MS = 10 * 60 * 1000;

/** What third-party clients need besides the clients: their consents, their metadata documents and the app's scopes. */
export interface ThirdPartyDeps {
  connections: Connections;
  documents: ClientMetadataDocuments;
  scopes: ScopeCatalog;
}

/** The grant type of the device authorization grant (RFC 8628). */
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

/** The grant type of the token exchange (RFC 8693): a native app's Google ID token for madAuth's tokens. */
const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';

/** The form's `name` for Apple: Apple's `fullName` as JSON (`{ "firstName", "lastName" }`), or a name as text. */
function parseName(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

/** The scopes madAuth knows among those asked for, as a grant stores them. */
const knownScopes = (scope: string | undefined): string[] => (scope ?? '').split(' ').filter((s) => (OIDC_SCOPES as readonly string[]).includes(s));

/** The claims of an access token beyond the standard ones. */
interface AccessTokenClaims extends JWTPayload {
  sub: string;
  client_id: string;
  scope: string;
  /** The user's session version, so ending their sessions ends the token's use at the user info. */
  sv: number;
}

/** The request's parameters: the query of a GET, the form of a POST; only those given once, as text. */
async function paramsOf(c: Context): Promise<Record<string, string>> {
  const raw = c.req.method === 'POST' ? await c.req.parseBody({ all: true }).catch(() => ({})) : c.req.queries();
  return Object.fromEntries(
    Object.entries(raw)
      .map(([key, value]) => [key, Array.isArray(value) ? (value.length === 1 ? value[0] : undefined) : value] as const)
      .filter((entry): entry is [string, string] => typeof entry[1] === 'string'),
  );
}

/** A part of an HTTP Basic header, which form-encodes the client ID and secret (RFC 6749, section 2.3.1). */
const formDecoded = (value: string): string | null => new URLSearchParams(`v=${value}`).get('v');

const sha256 = (value: string) => createHash('sha256').update(value).digest();

/** Whether `verifier` is the PKCE code verifier of `challenge` (S256). */
const pkceMatches = (verifier: string, challenge: string): boolean =>
  /^[A-Za-z0-9._~-]{43,128}$/.test(verifier) && sha256(verifier).toString('base64url') === challenge;

/** `at_hash` of an ID token: the left half of the access token's SHA-256. */
const atHash = (accessToken: string): string => sha256(accessToken).subarray(0, 16).toString('base64url');

/** What the scopes give away of the user: the address with `email`, the name with `profile`; the claims always. */
function userClaims(user: StoredUser, scope: string): Record<string, unknown> {
  const scopes = scope.split(' ');
  const claims = claimsFromJson(user.claims);
  return {
    ...(scopes.includes('email') ? { email: user.email, email_verified: user.emailVerified } : {}),
    ...(scopes.includes('profile') && user.name ? { name: user.name } : {}),
    ...(Object.keys(claims).length ? { claims } : {}),
  };
}

export function oidcEndpoints(app: Hono, ctx: AppContext, clients: OidcClients, thirdParty: ThirdPartyDeps): void {
  const { issuer } = ctx.config;
  const { keys } = ctx;
  const { connections, documents } = thirdParty;
  const endpoint = (name: string) => `${issuer}${OIDC_PATH}${name}`;
  /** What an admin allows of third-party clients; null: none connect. */
  const thirdPartySetting = async (): Promise<ThirdPartyClients | null> => storedThirdPartyClients(await ctx.settings.get(THIRD_PARTY_CLIENTS_SETTING));

  // OpenID Connect discovery and the OAuth server metadata (RFC 8414) are the same document: chat apps read either.
  const metadata = async (c: Context) => {
    // Short: an admin's change of the third-party clients shows within minutes.
    c.header('Cache-Control', 'public, max-age=300');
    // Read by browser apps too.
    c.header('Access-Control-Allow-Origin', '*');
    const allowed = await thirdPartySetting();
    return c.json({
      issuer,
      authorization_endpoint: endpoint('authorize'),
      token_endpoint: endpoint('token'),
      userinfo_endpoint: endpoint('userinfo'),
      end_session_endpoint: endpoint('logout'),
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      scopes_supported: scopesSupported(allowed),
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      device_authorization_endpoint: endpoint('device'),
      grant_types_supported: ['authorization_code', 'refresh_token', DEVICE_GRANT, TOKEN_EXCHANGE_GRANT],
      subject_types_supported: ['public'],
      // RS256 only when the key service has such a key: see "RS256 ID tokens" in docs/server.md.
      id_token_signing_alg_values_supported: (await canSign(keys, RSA_SIGNING_ALG)) ? [SIGNING_ALG, RSA_SIGNING_ALG] : [SIGNING_ALG],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      code_challenge_methods_supported: ['S256'],
      claims_supported: ['iss', 'sub', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'amr', 'at_hash', 'email', 'email_verified', 'name', 'claims'],
      authorization_response_iss_parameter_supported: true,
      claims_parameter_supported: false,
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
      // Chat apps identify themselves with a client ID metadata document, once an admin allows their hosts.
      ...(allowed ? { client_id_metadata_document_supported: true } : {}),
    });
  };
  app.get('/.well-known/openid-configuration', metadata);
  app.get('/.well-known/oauth-authorization-server', metadata);

  // --- Authorization ---

  /** An authorization request that can't go back to the client: its client or redirect URI is unknown. */
  const badRequest = (c: Context, message: string) => c.text(`This sign-in request is not valid: ${message}`, 400);

  /** The app's login page, as an admin set it; it also approves devices. */
  const appPage = async (): Promise<URL> => new URL(parseLoginUrl(await ctx.settings.loginUrl(), ctx.config.allowedOrigins) ?? '/', issuer);
  /** The app's login page, which signs the user in and goes back to `returnTo`. */
  const loginPage = async (returnTo: URL): Promise<string> => {
    const login = await appPage();
    login.searchParams.set(LOGIN_RETURN_PARAM, returnTo.toString());
    return login.toString();
  };

  /** The app's consent page, as an admin set it, for the authorization that waits with this id. */
  const consentPage = (setting: ThirdPartyClients, id: string): string => {
    const page = new URL(parseLoginUrl(setting.consentUrl, ctx.config.allowedOrigins) ?? '/', issuer);
    page.searchParams.set(CONSENT_PARAM, id);
    return page.toString();
  };

  /** Redirects back to the client's redirect URI with the answer, its `state` and the issuer (RFC 9207). */
  const backTo = (c: Context, redirectUri: string, state: string | undefined) => (answer: Record<string, string>) => {
    const url = new URL(redirectUri);
    for (const [key, value] of Object.entries(answer)) url.searchParams.set(key, value);
    if (state !== undefined) url.searchParams.set('state', state);
    url.searchParams.set('iss', issuer);
    return c.redirect(url.toString(), 302);
  };

  /** What is wrong with an authorization request whatever its client, as the error to send back; null if nothing. */
  const requestProblem = (params: Record<string, string>): [string, string] | null => {
    if (params.request !== undefined) return ['request_not_supported', 'Request objects are not supported.'];
    if (params.request_uri !== undefined) return ['request_uri_not_supported', 'request_uri is not supported.'];
    if (params.registration !== undefined) return ['registration_not_supported', 'registration is not supported.'];
    if (params.response_type !== 'code') return ['unsupported_response_type', 'Only response_type=code is supported.'];
    if (params.response_mode !== undefined && params.response_mode !== 'query') return ['invalid_request', 'Only response_mode=query is supported.'];
    // PKCE for every client, with a secret or without.
    if (params.code_challenge_method !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(params.code_challenge ?? '')) {
      return ['invalid_request', 'PKCE is required: a code_challenge with code_challenge_method=S256.'];
    }
    const prompts = (params.prompt ?? '').split(' ').filter(Boolean);
    if (prompts.includes('none') && prompts.length > 1) return ['invalid_request', 'prompt=none goes with no other value.'];
    const maxAge = params.max_age === undefined ? null : Number(params.max_age);
    if (maxAge !== null && !(Number.isInteger(maxAge) && maxAge >= 0)) return ['invalid_request', 'max_age must be a number of seconds.'];
    return null;
  };

  /**
   * The signed-in user, if they signed in recently enough for the request (`max_age`, `prompt=login`, and
   * `withinMs` when given); else the answer: `login_required` for `prompt=none`, otherwise the app's login page,
   * which comes back to the request. A sign-in that has to be new ends the one there is: the login page then shows
   * the dialog, and the user who comes back has just signed in. The way back asks for no new sign-in again.
   */
  const signedInFor = async (c: Context, params: Record<string, string>, fail: (error: string, description: string) => Response, withinMs?: number) => {
    const prompts = (params.prompt ?? '').split(' ').filter(Boolean);
    const maxAgeMs = params.max_age === undefined ? null : Number(params.max_age) * 1000;
    const limit = [maxAgeMs, withinMs ?? null].filter((ms): ms is number => ms !== null);
    const signIn = await ctx.currentSignIn(c);
    // Whoever impersonates the user must not get them signed in elsewhere: the client's tokens would outlive the
    // impersonation and not say who acts.
    if (signIn?.user.actor) return { answer: fail('access_denied', 'Not possible while impersonating a user: end the impersonation first.') };
    const recentEnough = !!signIn && signIn.signedInAt !== null && limit.every((ms) => Date.now() - signIn.signedInAt! <= ms);
    if (signIn && recentEnough && !prompts.includes('login')) return { signIn };
    if (prompts.includes('none')) return { answer: fail('login_required', 'The user is not signed in.') };
    if (signIn) await ctx.signOut(c);
    const returnTo = new URL(endpoint('authorize'));
    for (const [key, value] of Object.entries(params)) if (key !== 'max_age' && key !== 'prompt') returnTo.searchParams.set(key, value);
    const otherPrompts = prompts.filter((prompt) => prompt !== 'login');
    if (otherPrompts.length) returnTo.searchParams.set('prompt', otherPrompts.join(' '));
    return { answer: c.redirect(await loginPage(returnTo), 302) };
  };

  const authorize = async (c: Context) => {
    const params = await paramsOf(c);
    if (isUrlClientId(params.client_id)) return authorizeThirdParty(c, params);
    const client = params.client_id ? await clients.find(params.client_id) : null;
    if (!client) return badRequest(c, 'client_id is not the ID of a registered application.');
    const redirectUri = params.redirect_uri;
    if (!redirectUri || !matchesRedirectUri(clientInfo(client).redirectUris, redirectUri)) {
      return badRequest(c, 'redirect_uri is not one of the application’s registered redirect URIs.');
    }
    // From here on, the answer goes back to the client (RFC 9207: with the issuer).
    const back = backTo(c, redirectUri, params.state);
    const fail = (error: string, description: string) => back({ error, error_description: description });

    const problem = requestProblem(params);
    if (problem) return fail(...problem);
    const scopes = (params.scope ?? '').split(' ').filter(Boolean);
    if (!scopes.includes('openid')) return fail('invalid_scope', 'scope must include openid.');

    const signedIn = await signedInFor(c, params, fail);
    if ('answer' in signedIn) return signedIn.answer;
    const { signIn } = signedIn;

    // First-party clients, registered by an admin: no consent screen. `resource` is not theirs to choose: their
    // access tokens are for themselves.
    const user = signIn.stored;
    const grant: Grant = {
      clientId: client.id,
      userId: user.id,
      scope: knownScopes(params.scope).join(' '),
      authTime: Math.floor(signIn.signedInAt! / 1000),
      amr: signIn.amr.join(' '),
      sessionVersion: user.sessionVersion,
      resource: null,
    };
    const code = await clients.issueCode(grant, { redirectUri, nonce: params.nonce ?? null, codeChallenge: params.code_challenge! });
    return back({ code });
  };
  app.get(`${OIDC_PATH}authorize`, authorize);
  app.post(`${OIDC_PATH}authorize`, authorize);

  /**
   * The authorization of a third-party client (a chat app): its client ID is the URL of its metadata document, on a
   * host an admin allows, and its redirect URI one the document lists. It asks for a resource (RFC 8707) and for
   * scopes the admin allows; the user consents on the app's consent page, once per client and scopes.
   */
  const authorizeThirdParty = async (c: Context, params: Record<string, string>) => {
    const clientId = params.client_id!;
    const setting = await thirdPartySetting();
    if (!setting) return badRequest(c, 'client_id is not the ID of a registered application.');
    const urlProblem = clientIdUrlProblem(clientId, setting.hosts);
    if (urlProblem) return badRequest(c, `client_id ${urlProblem}.`);
    const fetched = await documents.get(clientId);
    if ('reason' in fetched) return badRequest(c, `client_id: the client's metadata document can't be used: ${fetched.reason}.`);
    const { metadata } = fetched;
    const redirectUri = params.redirect_uri;
    if (!redirectUri || !matchesRedirectUri(metadata.redirectUris, redirectUri)) {
      return badRequest(c, 'redirect_uri is not one of the redirect URIs of the client’s metadata document.');
    }
    const back = backTo(c, redirectUri, params.state);
    const fail = (error: string, description: string) => back({ error, error_description: description });

    const problem = requestProblem(params);
    if (problem) return fail(...problem);
    if (!params.resource || !setting.resources.includes(params.resource)) {
      return fail('invalid_target', `resource must be one of: ${setting.resources.join(', ')}.`);
    }
    const scopes = [...new Set((params.scope ?? '').split(' ').filter(Boolean))];
    if (!scopes.length) return fail('invalid_scope', 'scope is required.');
    const allowed = [...ALWAYS_ALLOWED_SCOPES, ...setting.scopes] as string[];
    const refused = scopes.filter((scope) => !allowed.includes(scope));
    if (refused.length) return fail('invalid_scope', `This client may not ask for: ${refused.join(' ')}.`);
    // The app's scopes count while the app lists them.
    const catalog = await thirdParty.scopes.all();
    const appScopes = scopes.filter((scope) => !(OIDC_SCOPES as readonly string[]).includes(scope));
    const unlisted = appScopes.filter((scope) => !catalog.scopes.some((s) => s.name === scope));
    if (unlisted.length && !catalog.complete) return fail('temporarily_unavailable', "The app's scopes can't be read right now. Try again later.");
    if (unlisted.length) return fail('invalid_scope', `The app no longer offers: ${unlisted.join(' ')}.`);

    const signedIn = await signedInFor(c, params, fail);
    if ('answer' in signedIn) return signedIn.answer;
    const user = signedIn.signIn.stored;
    // A scope that needs a role, only for a user who holds it, as for API keys.
    const claims = claimsFromJson(user.claims);
    const notHeld = appScopes.filter((scope) => !mayHold(catalog.scopes.find((s) => s.name === scope)!, claims));
    if (notHeld.length) return fail('access_denied', `The user may not give: ${notHeld.join(' ')}.`);

    const prompts = (params.prompt ?? '').split(' ').filter(Boolean);
    const consented = !prompts.includes('consent') && (await connections.covers(user.id, clientId, user.sessionVersion, scopes));
    if (!consented) {
      if (prompts.includes('none')) return fail('consent_required', 'The user has not consented to this client and these scopes.');
      // Consenting connects the client beyond this session: only right after signing in.
      const recent = await signedInFor(c, params, fail, CONSENT_SIGN_IN_MS);
      if ('answer' in recent) return recent.answer;
      const pending = await connections.startPending({
        userId: user.id,
        clientId,
        clientName: metadata.name,
        logoUri: metadata.logoUri,
        params: JSON.stringify(params),
        scope: scopes.join(' '),
      });
      return c.redirect(consentPage(setting, pending.id), 302);
    }

    const { signIn } = signedIn;
    const grant: Grant = {
      clientId,
      userId: user.id,
      scope: scopes.join(' '),
      authTime: Math.floor(signIn.signedInAt! / 1000),
      amr: signIn.amr.join(' '),
      sessionVersion: user.sessionVersion,
      resource: params.resource,
    };
    const code = await clients.issueCode(grant, { redirectUri, nonce: params.nonce ?? null, codeChallenge: params.code_challenge! });
    return back({ code });
  };

  // --- Tokens ---

  const tokenError = (c: Context, status: 400 | 401 | 500, error: string, description: string) => c.json({ error, error_description: description }, status);

  /** The Authorization header's HTTP Basic value, decoded (null without one), and the client's ID and secret in it, if it has both. */
  const basicCredentials = (header: string | undefined) => {
    const basic = header?.toLowerCase().startsWith('basic ') ? Buffer.from(header.slice(6).trim(), 'base64').toString('utf8') : null;
    const separator = basic?.indexOf(':') ?? -1;
    const fromHeader = basic !== null && separator > 0 ? { id: formDecoded(basic.slice(0, separator)), secret: formDecoded(basic.slice(separator + 1)) } : null;
    return { basic, fromHeader };
  };

  /** The client the request authenticates, by its secret (HTTP Basic or in the form) or, for a public client, its ID alone. */
  const authenticate = async (c: Context, form: Record<string, string>): Promise<StoredClient | Response> => {
    const header = c.req.header('authorization');
    const { basic, fromHeader } = basicCredentials(header);
    const invalidClient = () => {
      if (header !== undefined) c.header('WWW-Authenticate', 'Basic realm="madauth"');
      return tokenError(c, 401, 'invalid_client', 'The client is unknown, or its secret is wrong.');
    };
    if (basic !== null && !fromHeader) return invalidClient();
    if (fromHeader && (form.client_secret !== undefined || (form.client_id !== undefined && form.client_id !== fromHeader.id))) {
      return tokenError(c, 400, 'invalid_request', 'Authenticate the client one way only.');
    }
    const id = fromHeader?.id ?? form.client_id;
    const secret = fromHeader ? fromHeader.secret : form.client_secret;
    if (isUrlClientId(id ?? undefined)) {
      // A third-party client is a public one, on a host an admin allows still; it sends no secret. A client assertion
      // (private_key_jwt, which ChatGPT's document names too) is not checked: PKCE and the redirect URI bind the code.
      const setting = await thirdPartySetting();
      if (!setting || clientIdUrlProblem(id!, setting.hosts) || secret) return invalidClient();
      return thirdPartyClient(id!);
    }
    const client = id ? await clients.find(id) : null;
    if (!client) return invalidClient();
    // A client with a secret proves it; a public one has none to send (an empty one in an HTTP Basic header is none).
    const proven = client.secretHash === null ? !secret : typeof secret === 'string' && clients.checkSecret(client, secret);
    return proven ? client : invalidClient();
  };

  /** A third-party client as the token endpoint treats it: public, without the device flow or the token exchange, its ID tokens in ES256. */
  const thirdPartyClient = (id: string): StoredClient => ({
    id,
    name: new URL(id).hostname,
    secretHash: null,
    redirectUris: '[]',
    postLogoutRedirectUris: '[]',
    createdAt: 0,
    updatedAt: 0,
    updatedBy: null,
    deviceFlow: false,
    tokenExchange: false,
    idTokenAlg: SIGNING_ALG,
  });

  /**
   * The tokens of a grant: an access token (ES256), an ID token (with the scope `openid`, in the client's algorithm)
   * and the refresh token given, if any. The token endpoint checked that the client's algorithm has its key.
   */
  const tokens = async (c: Context, client: StoredClient, user: StoredUser, grant: Grant, scope: string, refreshToken: string | null, nonce: string | null) => {
    const idTokenAlg: SigningAlg = idTokenAlgOf(client);
    const extra = userClaims(user, scope);
    const amr = grant.amr.split(' ').filter(Boolean);
    const access: AccessTokenClaims = {
      sub: user.id,
      // For the resource the client asked for (RFC 8707), else for the client itself.
      aud: grant.resource ?? grant.clientId,
      client_id: grant.clientId,
      scope,
      auth_time: grant.authTime,
      jti: randomString(16),
      sv: user.sessionVersion,
      ...('claims' in extra ? { claims: extra.claims } : {}),
    };
    const accessToken = await signToken(keys, issuer, ACCESS_TOKEN_TYP, access, ACCESS_TOKEN_TTL_S);
    const idToken = !scope.split(' ').includes('openid') ? null : await signToken(
      keys,
      issuer,
      ID_TOKEN_TYP,
      { sub: user.id, aud: grant.clientId, auth_time: grant.authTime, amr, ...(nonce !== null ? { nonce } : {}), at_hash: atHash(accessToken), ...extra },
      ID_TOKEN_TTL_S,
      idTokenAlg,
    );
    return c.json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_TTL_S,
      ...(idToken ? { id_token: idToken } : {}),
      ...(refreshToken ? { refresh_token: refreshToken } : {}),
      scope,
    });
  };

  /**
   * Whether the token request's `resource` (RFC 8707), if any, is the grant's: a third-party client's tokens are for
   * the resource it was authorized for. A registered client's grant has none, and its `resource` is not looked at.
   */
  const targetProblem = (c: Context, grant: Grant, form: Record<string, string>): Response | null =>
    grant.resource && form.resource !== undefined && form.resource !== grant.resource ? tokenError(c, 400, 'invalid_target', 'resource is not the one of the authorization.') : null;

  /**
   * The scopes of a third-party client's refresh that still count: allowed by the admin, listed by the app and held
   * by the user's role, as for API keys at every use. Any other goes without an error, so the client stays connected.
   */
  const stillAllowed = async (scopes: string[], user: StoredUser): Promise<string[]> => {
    const setting = await thirdPartySetting();
    const allowed = [...ALWAYS_ALLOWED_SCOPES, ...(setting?.scopes ?? [])] as string[];
    const catalog = await thirdParty.scopes.all();
    const claims = claimsFromJson(user.claims);
    return scopes.filter((name) => {
      if (!allowed.includes(name)) return false;
      if ((OIDC_SCOPES as readonly string[]).includes(name)) return true;
      const scope = catalog.scopes.find((s) => s.name === name);
      // Until the app's list was read, its scopes are kept rather than dropped.
      return scope ? mayHold(scope, claims) : !catalog.complete;
    });
  };

  /** The answer to a third-party client whose user disconnected it (or whose consent ended). */
  const disconnected = (c: Context) => tokenError(c, 400, 'invalid_grant', 'The user disconnected this client.');

  /** A refresh token for a grant with the scope `offline_access`; none otherwise. */
  const refreshTokenFor = async (grant: Grant): Promise<string | null> =>
    grant.scope.split(' ').includes('offline_access') ? clients.startRefreshChain(grant) : null;

  /** The user of a grant if their sessions haven't ended since: a password reset or change, or a sign-in reset, ends the grant. */
  const userOf = async (grant: Grant): Promise<StoredUser | null> => {
    const user = await ctx.users.findById(grant.userId);
    return user && user.sessionVersion === grant.sessionVersion ? user : null;
  };

  /**
   * Logs why a client got no new tokens for its refresh token: the user sees only that the client asks them to sign
   * in again. Never the token. The client ID may be anyone's text, so it is quoted and cut.
   */
  const refreshRefused = (clientId: string | undefined, why: string, userId?: string) =>
    console.warn(`[madauth] Refresh refused for the client ${JSON.stringify((clientId ?? '').slice(0, 200))}${userId ? `, user ${userId}` : ''}: ${why}`);

  app.post(`${OIDC_PATH}token`, async (c) => {
    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');
    const form = await paramsOf(c);
    const client = await authenticate(c, form);
    if (client instanceof Response) {
      if (form.grant_type === 'refresh_token') refreshRefused(basicCredentials(c.req.header('authorization')).fromHeader?.id ?? form.client_id, 'the client is unknown or not allowed (any more), or its authentication is wrong.');
      return client;
    }
    // Before any grant is used up: a client set to RS256 whose key is gone gets server_error and keeps its code.
    const idTokenAlg = idTokenAlgOf(client);
    if (idTokenAlg !== SIGNING_ALG && !(await canSign(keys, idTokenAlg))) {
      if (form.grant_type === 'refresh_token') refreshRefused(client.id, `its ID tokens are signed with ${idTokenAlg}, but the key service has no such key any more.`);
      return tokenError(c, 500, 'server_error', `This application's ID tokens are signed with ${idTokenAlg}, but the key service has no such key any more.`);
    }

    if (form.grant_type === 'authorization_code') {
      const code = form.code ? await clients.useCode(form.code, client.id) : null;
      if (!code) return tokenError(c, 400, 'invalid_grant', 'The code is unknown, expired or used.');
      if (form.redirect_uri !== code.redirectUri) return tokenError(c, 400, 'invalid_grant', 'redirect_uri is not the one of the authorization request.');
      if (!form.code_verifier || !pkceMatches(form.code_verifier, code.codeChallenge)) return tokenError(c, 400, 'invalid_grant', 'code_verifier does not match the code_challenge.');
      const user = await userOf(code);
      if (!user) return tokenError(c, 400, 'invalid_grant', 'The sign-in has ended.');
      const target = targetProblem(c, code, form);
      if (target) return target;
      const refreshToken = await refreshTokenFor(code);
      if (isUrlClientId(client.id) && !(await connections.connected(user.id, client.id, user.sessionVersion))) return disconnected(c);
      return tokens(c, client, user, code, code.scope, refreshToken, code.nonce);
    }

    if (form.grant_type === DEVICE_GRANT) {
      const polled = form.device_code ? await clients.pollDevice(form.device_code, client.id) : ({ error: 'invalid_grant' } as const);
      if ('error' in polled) {
        const descriptions = {
          invalid_grant: 'The device code is unknown.',
          authorization_pending: 'The user has not approved the sign-in yet.',
          slow_down: `Poll every ${DEVICE_POLL_INTERVAL_S} seconds at most.`,
          expired_token: 'The device code expired: start again.',
          access_denied: 'The user denied the sign-in.',
        };
        return tokenError(c, 400, polled.error, descriptions[polled.error]);
      }
      const user = await userOf(polled.grant);
      if (!user) return tokenError(c, 400, 'invalid_grant', 'The sign-in has ended.');
      return tokens(c, client, user, polled.grant, polled.grant.scope, await refreshTokenFor(polled.grant), null);
    }

    if (form.grant_type === 'refresh_token') {
      const used = form.refresh_token ? await clients.useRefreshToken(form.refresh_token, client.id) : ({ error: 'unknown' } as const);
      if ('error' in used) {
        if (used.error === 'unknown') refreshRefused(client.id, 'the token is unknown, or its connection ended before.');
        else if (used.error === 'expired') refreshRefused(client.id, 'the token was not used for 30 days.', used.userId);
        else refreshRefused(client.id, `the token was used before, so its connection ends. The newest token was given out ${Math.round(used.sinceLastUseMs / 1000)} s ago.`, used.userId);
        return tokenError(c, 400, 'invalid_grant', 'The refresh token is unknown, expired or was used already.');
      }
      const user = await userOf(used.chain);
      if (!user) {
        await clients.endRefreshChain(used.chain.id);
        refreshRefused(client.id, "the user's sessions ended, e.g. with a password reset, or the user was deleted.", used.chain.userId);
        return tokenError(c, 400, 'invalid_grant', "The user's sessions ended: they sign in again.");
      }
      // A client may ask for fewer scopes than it was granted, never for more.
      const granted = used.chain.scope.split(' ');
      const asked = form.scope === undefined ? granted : form.scope.split(' ').filter(Boolean);
      if (!asked.every((scope) => granted.includes(scope))) {
        refreshRefused(client.id, 'it asks for more scopes than were granted.', user.id);
        return tokenError(c, 400, 'invalid_scope', 'scope asks for more than was granted.');
      }
      const target = targetProblem(c, used.chain, form);
      if (target) {
        refreshRefused(client.id, 'it asks for another resource than was granted.', user.id);
        return target;
      }
      if (!isUrlClientId(client.id)) return tokens(c, client, user, used.chain, asked.join(' '), used.token, null);
      if (!(await connections.connected(user.id, client.id, user.sessionVersion))) {
        refreshRefused(client.id, 'the user disconnected it.', user.id);
        return disconnected(c);
      }
      return tokens(c, client, user, used.chain, (await stillAllowed(asked, user)).join(' '), used.token, null);
    }

    if (form.grant_type === TOKEN_EXCHANGE_GRANT) return exchange(c, client, form);

    return tokenError(c, 400, 'unsupported_grant_type', `grant_type must be authorization_code, refresh_token, ${DEVICE_GRANT} or ${TOKEN_EXCHANGE_GRANT}.`);
  });

  // --- The token exchange (RFC 8693): a native app signs in with a Google ID token or an Apple identity token it obtained itself ---

  /** The provider `id` (`google`, `apple`), if it signs in now. */
  const providerSignIn = async (c: Context, id: 'google' | 'apple') => ((await ctx.enabled(c, id)) ? providerOf(await ctx.methods(c), id) : null);

  // The nonce for Google's or Apple's sign-in, kept for the client for five minutes and used once, so the token that
  // comes back was asked for by this client, just now. A WebView gets no cookie for it (see "Native apps" in docs/server.md).
  app.post(`${OIDC_PATH}nonce`, async (c) => {
    c.header('Cache-Control', 'no-store');
    const form = await paramsOf(c);
    const client = await authenticate(c, form);
    if (client instanceof Response) return client;
    if (!client.tokenExchange) return tokenError(c, 400, 'unauthorized_client', 'This application may not exchange tokens: an admin allows it with tokenExchange.');
    const [google, apple] = await Promise.all([providerSignIn(c, 'google'), providerSignIn(c, 'apple')]);
    if (!google && !apple) return tokenError(c, 400, 'invalid_request', 'Google and Apple sign-in are off on this server.');
    const nonce = await clients.issueNonce(client.id);
    return c.json({ nonce, ...(google ? { google_client_id: google.clientId } : {}), ...(apple ? { apple: true } : {}), expires_in: Math.floor(EXCHANGE_NONCE_TTL_MS / 1000) });
  });

  /**
   * The exchange: the user of the Google ID token or the Apple identity token (told apart by its issuer), signed
   * in as with `google/verify` or `apple/verify`, gets this client's tokens. Apple's `user` (its `fullName`, the
   * first time) comes as the form's `name`; its `authorization_code`, when the app passes one, is exchanged for the
   * refresh token that gives the authorization back when the user is deleted.
   */
  const exchange = async (c: Context, client: StoredClient, form: Record<string, string>) => {
    if (!client.tokenExchange) return tokenError(c, 400, 'unauthorized_client', 'This application may not exchange tokens: an admin allows it with tokenExchange.');
    if (form.subject_token_type !== ID_TOKEN_TYPE) return tokenError(c, 400, 'invalid_request', `subject_token_type must be ${ID_TOKEN_TYPE}: a Google ID token or an Apple identity token.`);
    const subject = form.subject_token;
    if (!subject) return tokenError(c, 400, 'invalid_request', 'subject_token is missing.');
    const method = isAppleToken(subject) ? 'apple' : 'google';
    const provider = await providerSignIn(c, method);
    const offLine = `${method === 'apple' ? 'Apple' : 'Google'} sign-in is off on this server.`;
    if (!provider) return tokenError(c, 400, 'invalid_grant', offLine);
    // The nonce in the token must be one this client got from madAuth, fresh and unused: used up before the
    // provider's signature is checked, so a token that fails there takes a new nonce too.
    let nonce: unknown;
    try {
      nonce = decodeJwt(subject).nonce;
    } catch {
      return tokenError(c, 400, 'invalid_grant', 'subject_token is not a JWT.');
    }
    if (typeof nonce !== 'string' || !(await clients.useNonce(nonce, client.id))) {
      return tokenError(c, 400, 'invalid_grant', 'The nonce in subject_token is not one this application got from madAuth, or it expired or was used already.');
    }
    const verified = method === 'apple' ? await verifyAppleSubject(provider, subject, nonce, form) : await verifyGoogleSubject(provider, subject, nonce);
    if ('reason' in verified) return tokenError(c, 400, 'invalid_grant', `subject_token: ${verified.reason}.`);
    const resolved = await resolveProviderUser(ctx, method === 'apple' ? asAppleProvider(provider) : GOOGLE, verified.profile, localeOf(form.locale));
    if (!resolved.ok) {
      if (resolved.error === 'temporarily_unavailable') return c.json({ error: 'temporarily_unavailable', error_description: resolved.message }, 503);
      return tokenError(c, 400, 'invalid_grant', resolved.message);
    }
    const step = await ctx.signInForTokens(c, resolved.user, [method], method, verified.known);
    if ('disabled' in step) return tokenError(c, 400, 'invalid_grant', offLine);
    // A second factor, or a setup: only a browser can take that step, through the authorization code flow.
    if ('next' in step) return c.json({ error: 'interaction_required', error_description: 'The sign-in needs a step a browser takes: sign in through the authorization endpoint.', next: step.next, factors: step.factors }, 400);
    const grant: Grant = {
      clientId: client.id,
      userId: step.stored.id,
      scope: knownScopes(form.scope).join(' '),
      authTime: Math.floor(Date.now() / 1000),
      amr: method,
      sessionVersion: step.stored.sessionVersion,
      resource: null,
    };
    return tokens(c, client, step.stored, grant, grant.scope, await refreshTokenFor(grant), null);
  };

  /** What a subject token proved: the profile to resolve the user with, and what the sign-in knows beyond the record (Google's picture, Apple's name). */
  type Subject = { profile: ProviderProfile; known?: { name?: string; picture?: string } } | { reason: string };

  const verifyGoogleSubject = async (google: StoredProvider, subject: string, nonce: string): Promise<Subject> => {
    const verified = await verifyGoogleIdToken(subject, { clientId: google.clientId, nonce, keys: ctx.config.jwksResolver });
    return verified.ok ? { profile: toProfile(verified.profile), known: verified.profile } : { reason: verified.reason };
  };

  const verifyAppleSubject = async (apple: StoredProvider, subject: string, nonce: string, form: Record<string, string>): Promise<Subject> => {
    const fetchFn = ctx.config.oidcFetch ?? fetch;
    const claims = await verifyAppleIdToken(subject, { audiences: [apple.clientId, ...(apple.bundleIds ?? [])], nonce, keys: ctx.providerKeys(APPLE_ENDPOINTS.jwksUri) });
    if (!claims) return { reason: "not an identity token Apple issued for this server's Services ID or App IDs with this nonce" };
    const { email, verified } = appleProfile(claims);
    if (!email || !verified) return { reason: 'Apple sent no verified e-mail address' };
    const name = appleUserName(form.name === undefined ? undefined : { name: parseName(form.name) });
    let secret: string | undefined;
    if (form.authorization_code) {
      const credentials = await appleCredentialsOf(ctx, apple);
      const exchanged = credentials && (await exchangeAppleCode(credentials, { clientId: claims.aud, code: form.authorization_code }, fetchFn));
      if (!exchanged) return { reason: "Apple did not accept authorization_code for the token's App ID" };
      if (exchanged.refreshToken) secret = await encryptAppleGrant(ctx.keys, { clientId: claims.aud, refreshToken: exchanged.refreshToken });
    }
    return { profile: { key: appleAccountKey(claims.sub), email, ...(name ? { name } : {}), ...(secret ? { secret } : {}) }, known: name ? { name } : undefined };
  };

  // --- The device authorization grant (RFC 8628): the device's side ---

  // A device without a browser (a TV, a command-line tool) asks for a code the user types on another device.
  app.post(`${OIDC_PATH}device`, async (c) => {
    c.header('Cache-Control', 'no-store');
    const form = await paramsOf(c);
    const client = await authenticate(c, form);
    if (client instanceof Response) return client;
    if (!client.deviceFlow) return tokenError(c, 400, 'unauthorized_client', 'This application may not use the device authorization grant: an admin allows it with deviceFlow.');
    const started = await clients.startDevice(client.id, knownScopes(form.scope).join(' '));
    const page = await appPage();
    const complete = new URL(page);
    complete.searchParams.set(DEVICE_CODE_PARAM, formatUserCode(started.userCode));
    return c.json({
      device_code: started.deviceCode,
      user_code: formatUserCode(started.userCode),
      verification_uri: page.toString(),
      verification_uri_complete: complete.toString(),
      expires_in: Math.floor(DEVICE_CODE_TTL_MS / 1000),
      interval: DEVICE_POLL_INTERVAL_S,
    });
  });

  // --- The device authorization grant: the user's side, on the app's page with a session ---

  const invalidDeviceCode = (c: Context) => error(c, 404, 'device_code_invalid', 'This code is unknown, expired or was used already.');

  /**
   * Takes one of the user's five tries of ten minutes before a code is looked up: a code of 34 bits is guessable
   * with enough tries, also with many requests at once. The write lands only against the count it read, so
   * parallel requests count one each. Resolves to the answer when the user has to wait, else to null; a right
   * code gives the tries back.
   */
  const takeGuess = async (c: Context, userId: string): Promise<Response | null> => {
    for (let attempt = 0; attempt < 10; attempt++) {
      const user = await ctx.users.findById(userId);
      if (!user) return noSession(c);
      const now = Date.now();
      const inWindow = user.wrongDeviceCodeAt !== null && now - user.wrongDeviceCodeAt < WRONG_DEVICE_CODES_WINDOW_MS;
      const wrong = inWindow ? (user.wrongDeviceCodes ?? 0) : 0;
      if (wrong >= MAX_WRONG_DEVICE_CODES) return error(c, 429, 'too_many_attempts', 'Too many wrong codes. Try again in a few minutes.');
      const patch = { wrongDeviceCodes: wrong + 1, wrongDeviceCodeAt: inWindow ? user.wrongDeviceCodeAt : now };
      if (await ctx.users.countDeviceCode(user, patch)) return null;
    }
    return error(c, 429, 'too_many_attempts', 'Too many codes at once. Try again in a moment.');
  };

  // What the device asks for, bound to this user from now on: only they can approve or deny it.
  app.post('/auth/device/lookup', async (c) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const wait = await takeGuess(c, signIn.user.id);
    if (wait) return wait;
    const userCode = normalizeUserCode((await body(c)).code);
    const pending = userCode ? await clients.lookupDevice(userCode, signIn.user.id) : null;
    if (!pending) return invalidDeviceCode(c);
    // A right code: the tries are the user's again.
    await ctx.users.updateUser(signIn.user.id, { wrongDeviceCodes: 0 });
    // The client exists: it authenticated when it started.
    const client = await clients.find(pending.clientId);
    if (!client) return invalidDeviceCode(c);
    return c.json({ code: formatUserCode(pending.userCode), client: { id: client.id, name: client.name }, scope: pending.scope.split(' ').filter(Boolean), expiresAt: pending.expiresAt });
  });

  // The user's decision, with how they signed in, which the device's tokens carry (auth_time, amr).
  const decide = (decision: 'approved' | 'denied') => async (c: Context) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const userCode = normalizeUserCode((await body(c)).code);
    // The device's tokens say when the user signed in: a session that doesn't know (from before 0.6) signs in again.
    if (decision === 'approved' && signIn.signedInAt === null) return reauthRequired(c);
    const authTime = Math.floor((signIn.signedInAt ?? Date.now()) / 1000);
    const made = userCode ? await clients.decideDevice(userCode, signIn.user.id, decision, { authTime, amr: signIn.amr.join(' '), sessionVersion: signIn.stored.sessionVersion }) : false;
    return made ? c.json({}) : invalidDeviceCode(c);
  };
  app.post('/auth/device/approve', decide('approved'));
  app.post('/auth/device/deny', decide('denied'));

  // --- User info ---

  const userinfo = async (c: Context) => {
    c.header('Cache-Control', 'no-store');
    const form = c.req.method === 'POST' ? await paramsOf(c) : {};
    const token = bearerTokenOf(c.req.header('authorization')) ?? form.access_token;
    const claims = await readToken<AccessTokenClaims>(keys, issuer, ACCESS_TOKEN_TYP, token);
    const user = claims ? await ctx.users.findById(claims.sub) : null;
    if (!claims || !user || user.sessionVersion !== claims.sv) {
      c.header('WWW-Authenticate', 'Bearer error="invalid_token"');
      return tokenError(c, 401, 'invalid_token', 'The access token is invalid or expired, or the user signed out everywhere.');
    }
    return c.json({ sub: user.id, ...userClaims(user, claims.scope) });
  };
  app.get(`${OIDC_PATH}userinfo`, userinfo);
  app.post(`${OIDC_PATH}userinfo`, userinfo);

  // --- Signing out (RP-initiated logout) ---

  const logout = async (c: Context) => {
    const params = await paramsOf(c);
    // Only a client that signed the user in, with its ID token, signs them out: no page of madAuth's asks the user.
    const hint = await readToken<JWTPayload & { sub: string }>(keys, issuer, ID_TOKEN_TYP, params.id_token_hint, { allowExpired: true });
    const clientId = typeof hint?.aud === 'string' ? hint.aud : null;
    if (!hint || !clientId) return c.text('This sign-out request is not valid: id_token_hint must be an ID token madAuth issued.', 400);
    if (params.client_id !== undefined && params.client_id !== clientId) return c.text('This sign-out request is not valid: client_id is not the ID token’s.', 400);
    const client = await clients.find(clientId);
    if (!client) return c.text('This sign-out request is not valid: the application is not registered (any more).', 400);
    const target = params.post_logout_redirect_uri;
    if (target !== undefined && !clientInfo(client).postLogoutRedirectUris.includes(target)) {
      return c.text('This sign-out request is not valid: post_logout_redirect_uri is not one of the application’s registered URIs.', 400);
    }
    // The session ends if it is the user's the ID token names; the client's refresh tokens of them in any case.
    const signIn = await ctx.currentSignIn(c);
    // Also for someone who impersonates a user just now: their own session ends, and the impersonation with it.
    if (signIn && [signIn.user.id, signIn.user.actor?.id].includes(hint.sub)) await ctx.signOut(c);
    await clients.endRefreshChains(hint.sub, client.id);
    const url = new URL(target ?? `${issuer}/`);
    if (target !== undefined && params.state !== undefined) url.searchParams.set('state', params.state);
    return c.redirect(url.toString(), 302);
  };
  app.get(`${OIDC_PATH}logout`, logout);
  app.post(`${OIDC_PATH}logout`, logout);
}

// Third-party clients of the OpenID Connect provider: chat apps such as Claude and ChatGPT that connect to your
// app's MCP server in the user's name. They aren't registered by an admin: each identifies itself with a client ID
// metadata document (CIMD), an https URL on a host the admin allows, which madAuth fetches. The user consents on
// your app's consent page. See "Chat apps and other third-party clients" in docs/server.md.
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { OIDC_SCOPES, redirectUriProblem, MAX_REDIRECT_URIS } from './oidc-clients.js';
import { parseLoginUrl } from './settings.js';
import type { Scope } from './api-keys.js';

/** The id of the setting that holds {@link ThirdPartyClients}. */
export const THIRD_PARTY_CLIENTS_SETTING = 'thirdPartyClients';

/** The scopes every third-party client may ask for, whatever the setting lists: the sign-in itself and a refresh token. */
export const ALWAYS_ALLOWED_SCOPES = ['openid', 'offline_access'] as const;

/** The OpenID Connect scopes the setting may list next to the app's: what they give away of the user. */
const USER_SCOPES = ['profile', 'email'];

const MAX_HOSTS = 20;
const MAX_RESOURCES = 10;
const MAX_SCOPES = 20;
/** The longest client ID (a URL) madAuth takes. */
export const MAX_CLIENT_ID_URL = 512;
const MAX_RESOURCE = 512;

/**
 * What an admin allows of third-party clients (`setSettings({ thirdPartyClients })`): which hosts' metadata documents
 * count, which resources (RFC 8707) their access tokens may be for, which scopes they may get, and the app's page
 * where the user consents.
 */
export interface ThirdPartyClients {
  /** The hosts whose client ID URLs count, e.g. `['claude.ai', 'chatgpt.com']`: exactly these, no subdomains. */
  hosts: string[];
  /** The resources a client may ask for (`resource`), each the `aud` of its access tokens: e.g. `['https://projectmatch.io/mcp']`. */
  resources: string[];
  /** The scopes a client may get besides `openid` and `offline_access`: the app's (from API_KEY_SCOPES_URL), `profile` and `email`. */
  scopes: string[];
  /** The app's consent page: a path on the issuer's origin or a URL on one of ALLOWED_ORIGINS, like the login page. */
  consentUrl: string;
}

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Whether `value` is a resource indicator madAuth takes: an absolute https URL without a fragment (http only on this computer). */
function resourceProblem(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > MAX_RESOURCE || !URL.canParse(value)) return 'must be an absolute URL';
  const url = new URL(value);
  if (value.includes('#')) return 'must not have a fragment (#)';
  const loopback = url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  return url.protocol === 'https:' || loopback ? null : 'must use https';
}

/**
 * The setting as an admin passes it, or why it can't be one. `appScopes` are the scopes the app lists now; with
 * `complete` false the app's list couldn't be read yet, so a scope that isn't madAuth's can't be checked.
 */
export function parseThirdPartyClients(
  value: unknown,
  allowedOrigins: readonly string[],
  appScopes: { scopes: readonly Scope[]; complete: boolean },
): ThirdPartyClients | { error: string; unavailable?: true } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { error: 'thirdPartyClients must be an object with hosts, resources, scopes and consentUrl, or null.' };
  const { hosts, resources, scopes, consentUrl } = value as Record<string, unknown>;
  if (!Array.isArray(hosts) || !hosts.length || hosts.length > MAX_HOSTS || !hosts.every((h) => typeof h === 'string' && HOST.test(h))) {
    return { error: `thirdPartyClients.hosts must list 1 to ${MAX_HOSTS} host names in lower case, e.g. "claude.ai" (no scheme, port or path).` };
  }
  if (!Array.isArray(resources) || !resources.length || resources.length > MAX_RESOURCES) return { error: `thirdPartyClients.resources must list 1 to ${MAX_RESOURCES} URLs.` };
  for (const resource of resources) {
    const problem = resourceProblem(resource);
    if (problem) return { error: `thirdPartyClients.resources: ${JSON.stringify(resource)} ${problem}.` };
  }
  if (!Array.isArray(scopes) || scopes.length > MAX_SCOPES || !scopes.every((s) => typeof s === 'string')) return { error: `thirdPartyClients.scopes must list at most ${MAX_SCOPES} scopes.` };
  const listed = (scopes as string[]).filter((s) => !(ALWAYS_ALLOWED_SCOPES as readonly string[]).includes(s));
  for (const scope of listed) {
    if (USER_SCOPES.includes(scope)) continue;
    if (scope.startsWith('madauth:')) return { error: `thirdPartyClients.scopes: ${scope} is one of madAuth's own scopes, which no third-party client gets.` };
    if (!appScopes.scopes.some((s) => s.name === scope)) {
      if (!appScopes.complete) return { error: "The app's scopes (API_KEY_SCOPES_URL) can't be read right now, so the scopes can't be checked. Try again later.", unavailable: true };
      return { error: `thirdPartyClients.scopes: ${scope} is neither profile, email nor one of the scopes your app lists at API_KEY_SCOPES_URL.` };
    }
  }
  const consent = parseLoginUrl(consentUrl, allowedOrigins);
  if (!consent) return { error: 'thirdPartyClients.consentUrl must be a path on the issuer\'s origin (e.g. "/connect") or an absolute URL on one of ALLOWED_ORIGINS.' };
  return { hosts: [...new Set(hosts as string[])], resources: [...new Set(resources as string[])], scopes: [...new Set(listed)], consentUrl: consent };
}

/** The setting as stored, if it is one (an older or broken value counts as none: third-party clients are off). */
export function storedThirdPartyClients(value: unknown): ThirdPartyClients | null {
  if (!value || typeof value !== 'object') return null;
  const { hosts, resources, scopes, consentUrl } = value as Partial<ThirdPartyClients>;
  const strings = (list: unknown): list is string[] => Array.isArray(list) && list.every((s) => typeof s === 'string');
  return strings(hosts) && strings(resources) && strings(scopes) && typeof consentUrl === 'string' ? { hosts, resources, scopes, consentUrl } : null;
}

/** The scopes the discovery document names: madAuth's own and those third-party clients may get. */
export const scopesSupported = (thirdParty: ThirdPartyClients | null): string[] => [...new Set([...OIDC_SCOPES, ...(thirdParty?.scopes ?? [])])];

/**
 * Whether a client ID looks like a URL at all, so it is meant as a metadata document rather than a registered
 * client's ID (`mc_…`).
 */
export const isUrlClientId = (clientId: string | undefined): clientId is string => !!clientId && clientId.startsWith('https://');

/**
 * Why `clientId` can't be the URL of a metadata document madAuth fetches, or null if it can: https on one of
 * `hosts`, without a port, user name, query or fragment, with a path other than `/` and in its canonical form (so
 * no `.` or `..` segments). The draft (draft-ietf-oauth-client-id-metadata-document, section 3) compares client IDs as
 * strings, so a URL a browser would write differently is refused rather than read as another.
 */
export function clientIdUrlProblem(clientId: string, hosts: readonly string[]): string | null {
  if (clientId.length > MAX_CLIENT_ID_URL || !URL.canParse(clientId)) return 'is not a URL';
  const url = new URL(clientId);
  if (url.protocol !== 'https:') return 'must use https';
  if (url.href !== clientId) return 'must be a URL in its canonical form';
  if (url.username || url.password || url.port || url.search || url.hash) return 'must have no user name, port, query or fragment';
  if (url.pathname === '/') return 'must have a path';
  if (!hosts.includes(url.hostname)) return `is on ${url.hostname}, which is not one of the hosts an admin allows`;
  return null;
}

/** What madAuth takes from a client's metadata document. */
export interface ClientMetadata {
  /** The client ID, the document's URL. */
  clientId: string;
  /** `client_name`, else the host. */
  name: string;
  redirectUris: string[];
  /** `logo_uri`, if it is https. */
  logoUri: string | null;
  /** `client_uri`, if it is https. */
  clientUri: string | null;
}

const MAX_NAME = 100;
const SHARED_SECRET_METHODS = ['client_secret_basic', 'client_secret_post', 'client_secret_jwt'];

const httpsUrl = (value: unknown): string | null =>
  typeof value === 'string' && value.length <= 1024 && URL.canParse(value) && new URL(value).protocol === 'https:' ? value : null;

/**
 * The metadata of the document fetched from `clientId`, or why it is none. madAuth's third-party clients are public
 * clients (`none`, with PKCE): a document that names authentication methods must allow `none`, and one with a
 * secret, a shared-secret method or both `jwks` and `jwks_uri` is refused (section 4.1 of the draft).
 */
export function parseClientMetadata(clientId: string, input: unknown): ClientMetadata | { reason: string } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { reason: 'the document is not a JSON object' };
  const doc = input as Record<string, unknown>;
  if (doc.client_id !== clientId) return { reason: 'its client_id is not the URL it was fetched from' };
  if (doc.client_secret !== undefined || doc.client_secret_expires_at !== undefined) return { reason: 'it has a client secret' };
  if (doc.jwks !== undefined && doc.jwks_uri !== undefined) return { reason: 'it has both jwks and jwks_uri' };
  const methods = doc.token_endpoint_auth_methods_supported;
  const method = doc.token_endpoint_auth_method;
  const named = [...(Array.isArray(methods) ? methods : []), ...(method !== undefined ? [method] : [])];
  if (named.some((m) => typeof m !== 'string' || SHARED_SECRET_METHODS.includes(m))) return { reason: 'it names a shared-secret authentication method' };
  const allowsNone = Array.isArray(methods) ? methods.includes('none') : method === undefined || method === 'none';
  if (!allowsNone) return { reason: 'it does not allow token_endpoint_auth_method "none": madAuth takes public clients with PKCE only' };
  const uris = doc.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || uris.length > MAX_REDIRECT_URIS) return { reason: `it must list 1 to ${MAX_REDIRECT_URIS} redirect_uris` };
  for (const uri of uris) {
    const problem = redirectUriProblem(uri);
    if (problem) return { reason: `its redirect URI ${JSON.stringify(uri)} ${problem}` };
  }
  // A name shown on the consent page: no control characters, and not longer than a line.
  const name = typeof doc.client_name === 'string' ? doc.client_name.replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, MAX_NAME) : '';
  return { clientId, name: name || new URL(clientId).hostname, redirectUris: uris as string[], logoUri: httpsUrl(doc.logo_uri), clientUri: httpsUrl(doc.client_uri) };
}

/** Addresses madAuth never fetches a document from: this computer, private networks and the other special-use ranges (RFC 6890). */
const SPECIAL_USE = (() => {
  const list = new BlockList();
  for (const [net, prefix] of [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
    ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
  ] as const) list.addSubnet(net, prefix, 'ipv4');
  for (const [net, prefix] of [
    ['::', 128], ['::1', 128], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
  ] as const) list.addSubnet(net, prefix, 'ipv6');
  return list;
})();

/** Whether an address is one madAuth must not fetch from. An IPv4 address mapped into IPv6 counts as the IPv4 one. */
export function isSpecialUseAddress(address: string): boolean {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1];
  if (mapped) return SPECIAL_USE.check(mapped, 'ipv4');
  const family = isIP(address);
  if (family === 4) return SPECIAL_USE.check(address, 'ipv4');
  if (family === 6) return /^::ffff:/i.test(address) || SPECIAL_USE.check(address, 'ipv6');
  return true;
}

/** Resolves a host to its addresses, as the fetch will. */
export type ResolveHost = (host: string) => Promise<string[]>;

const resolveHost: ResolveHost = async (host) => (await lookup(host, { all: true, verbatim: true })).map((entry) => entry.address);

/** The largest document madAuth reads: the draft recommends 5 KB; a client's metadata is far smaller. */
export const MAX_DOCUMENT_BYTES = 10 * 1024;
const FETCH_TIMEOUT_MS = 5_000;
/** How long a document counts at least and at most, whatever its Cache-Control says; an hour without one. */
const MIN_TTL_MS = 5 * 60 * 1000;
const MAX_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_TTL_MS = 60 * 60 * 1000;
/** How long a document fetched before stays usable when it can't be fetched again (section 6.1: a transient failure keeps it). */
const STALE_MS = 24 * 60 * 60 * 1000;
const MAX_CACHED = 200;
/** How long a document that can't be used (not a transient failure) isn't fetched again: anyone can name any URL on an allowed host. */
const FAILURE_TTL_MS = 60 * 1000;

/** How long a document counts by its Cache-Control header, within the bounds. */
function ttlOf(cacheControl: string | null): number {
  const maxAge = /(?:^|,)\s*max-age=(\d+)/i.exec(cacheControl ?? '')?.[1];
  const wanted = maxAge !== undefined ? Number(maxAge) * 1000 : /no-store|no-cache/i.test(cacheControl ?? '') ? 0 : DEFAULT_TTL_MS;
  return Math.min(MAX_TTL_MS, Math.max(MIN_TTL_MS, wanted));
}

/** The body of a response, or null if it has more than `max` bytes. Rejects when reading fails (e.g. the timeout). */
async function readLimited(res: Response, max: number): Promise<string | null> {
  if (Number(res.headers.get('content-length') ?? 0) > max) return null;
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * The metadata documents of third-party clients, fetched when first needed and kept for their Cache-Control's
 * time (5 minutes to a day). Against server-side request forgery: only https on an allowed host (the caller checks
 * the URL with {@link clientIdUrlProblem}), never a redirect, never an address of this computer or a private network,
 * at most 10 KB within 5 seconds. A document that can't be used isn't fetched again for a minute; on a transient
 * failure (no answer, a 5xx, a timeout) the document fetched before stays for a day.
 */
export class ClientMetadataDocuments {
  private readonly cache = new Map<string, { metadata: ClientMetadata; fetchedAt: number; freshUntil: number }>();
  /** Documents that could not be used, with why, until they are tried again. */
  private readonly failures = new Map<string, { reason: string; until: number }>();

  constructor(
    // Not `fetch` itself: Cloudflare Workers refuse a fetch that is called as a method of another object.
    private readonly fetcher: typeof fetch = (input, init) => fetch(input, init),
    private readonly resolve: ResolveHost = resolveHost,
  ) {}

  async get(clientId: string): Promise<{ metadata: ClientMetadata } | { reason: string }> {
    const now = Date.now();
    const cached = this.cache.get(clientId);
    if (cached && cached.freshUntil > now) return { metadata: cached.metadata };
    const failed = this.failures.get(clientId);
    if (failed && failed.until > now) return { reason: failed.reason };
    const fetched = await this.fetchDocument(clientId);
    if ('metadata' in fetched) {
      if (this.cache.size >= MAX_CACHED) this.cache.delete(this.cache.keys().next().value!);
      this.cache.set(clientId, { metadata: fetched.metadata, fetchedAt: now, freshUntil: now + fetched.ttl });
      this.failures.delete(clientId);
      return { metadata: fetched.metadata };
    }
    if (cached && fetched.transient && now - cached.fetchedAt < STALE_MS) return { metadata: cached.metadata };
    if (fetched.transient) return { reason: fetched.reason };
    this.cache.delete(clientId);
    if (this.failures.size >= MAX_CACHED) this.failures.delete(this.failures.keys().next().value!);
    this.failures.set(clientId, { reason: fetched.reason, until: now + FAILURE_TTL_MS });
    return { reason: fetched.reason };
  }

  private async fetchDocument(clientId: string): Promise<{ metadata: ClientMetadata; ttl: number } | { reason: string; transient: boolean }> {
    const { hostname } = new URL(clientId);
    const addresses = await this.resolve(hostname).catch(() => null);
    if (!addresses?.length) return { reason: `${hostname} could not be resolved`, transient: true };
    if (addresses.some(isSpecialUseAddress)) return { reason: `${hostname} resolves to an address of this computer or a private network`, transient: false };
    const init: RequestInit = { headers: { Accept: 'application/json' }, redirect: 'manual', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) };
    const res = await this.fetcher(clientId, init).catch((e: Error) => e);
    if (res instanceof Error) return { reason: `the document could not be fetched (${res.message})`, transient: true };
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return { reason: res.status >= 300 && res.status < 400 || res.type === 'opaqueredirect' ? 'the document URL redirects, which madAuth does not follow' : `the document URL answered ${res.status}`, transient: res.status >= 500 };
    }
    const text = await readLimited(res, MAX_DOCUMENT_BYTES).catch((e: Error) => e);
    if (text instanceof Error) return { reason: `the document could not be read (${text.message})`, transient: true };
    if (text === null) return { reason: `the document is larger than ${MAX_DOCUMENT_BYTES / 1024} KB`, transient: false };
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      return { reason: 'the document is not JSON', transient: false };
    }
    const metadata = parseClientMetadata(clientId, json);
    return 'reason' in metadata ? { reason: metadata.reason, transient: false } : { metadata, ttl: ttlOf(res.headers.get('cache-control')) };
  }
}

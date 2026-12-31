// Impersonation: a user with the role `impersonate` uses the app as another user for a short time. Their own session
// stays at the browser (its renewal token), and next to it a cookie says whom they act as and until when. Every
// request checks both, so the impersonation ends with the role, with their own session, or when the user ends it.
// The session token names the actor in `act` (RFC 8693, section 4.1). See "Impersonation" in docs/server.md.
import type { JWTPayload } from 'jose';
import { claimsFromJson, isAdmin, rolesOf } from './claims.js';
import type { StoredUser } from './users.js';

/** The role that may impersonate other users. The role `admin` alone does not. */
export const IMPERSONATE_ROLE = 'impersonate';

/** How the session of an impersonation was authenticated (`amr`): not by the user. */
export const IMPERSONATION_AMR = 'impersonation';

/** How long an impersonation lasts unless IMPERSONATION_TTL says otherwise. */
export const DEFAULT_IMPERSONATION_TTL = 30 * 60;

/** The longest IMPERSONATION_TTL. */
export const MAX_IMPERSONATION_TTL = 60 * 60;

/** The longest reason, in characters. */
export const MAX_REASON_LENGTH = 200;

/** Name of the cookie that holds the impersonation; only sent to the madAuth server (Path=/auth, no Domain). */
export const IMPERSONATION_COOKIE = 'madauth_impersonation';

/** JWT `typ` header of the impersonation cookie's token, so it is never accepted as another kind, or another as it. */
export const IMPERSONATION_TYP = 'madauth-impersonation+jwt';

/** The impersonation cookie's token; its `exp` is when the impersonation ends, whatever is renewed meanwhile. */
export interface ImpersonationClaims extends JWTPayload {
  /** The user who is impersonated, with their session version when it started. */
  sub: string;
  sv: number;
  /** The impersonation's session. */
  sid: string;
  /** Who acts. */
  act: { sub: string };
  /** The actor's own session: the impersonation ends with it. */
  asid: string;
}

const claimsOf = (user: StoredUser) => ({ claims: claimsFromJson(user.claims) });

/** Whether a user may impersonate others, by their claims as stored. */
export const mayImpersonate = (user: StoredUser): boolean => rolesOf(claimsOf(user)).includes(IMPERSONATE_ROLE);

/**
 * Why nobody may impersonate a user, or null: an admin, or another holder of the role `impersonate` (whose actions
 * would be blamed on the wrong person), or someone whose address isn't confirmed, who never signed in.
 */
export function protectedFromImpersonation(user: StoredUser): string | null {
  if (isAdmin(claimsOf(user))) return 'A user with the role "admin" can\'t be impersonated.';
  if (mayImpersonate(user)) return `A user with the role "${IMPERSONATE_ROLE}" can't be impersonated.`;
  return user.emailVerified ? null : "A user whose e-mail address isn't confirmed can't be impersonated.";
}

/** The reason as a request gave it: trimmed, without control characters; undefined if there is none, null if it is not usable. */
export function parseReason(value: unknown): string | undefined | null {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') return null;
  const reason = value.replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
  return reason.length > MAX_REASON_LENGTH ? null : reason || undefined;
}

/**
 * The only requests an impersonated session can make to madAuth: reading, and ending it. Every other route under
 * /auth, also one added later, is refused, so a route that changes the account can't be forgotten here. Before you add
 * one: it must change nothing of the user's and give out nothing that outlives the impersonation.
 */
const ALLOWED: readonly RegExp[] = [
  /^GET \/auth\/(config|session|methods|sessions|connections|api-keys|api-keys\/scopes|authenticator\/status|sms\/status)$/,
  /^POST \/auth\/(logout|impersonation\/end)$/,
  // Checks the API key that comes with the request, whoever is signed in.
  /^POST \/auth\/api-keys\/verify$/,
  // Called by other applications with credentials of their own; signing out is allowed.
  /^(GET|POST) \/auth\/oidc\/(userinfo|logout)$/,
  /^POST \/auth\/oidc\/(token|nonce|device)$/,
  // Refuses an impersonated session itself, to answer the application as OAuth 2.0 demands.
  /^(GET|POST) \/auth\/oidc\/authorize$/,
];

/** Whether an impersonated session may make this request, see {@link ALLOWED}. */
export const allowedWhileImpersonating = (method: string, path: string): boolean => ALLOWED.some((route) => route.test(`${method} ${path}`));

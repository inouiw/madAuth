/** The signed-in user as returned to apps. */
export interface MadauthUser {
  /** Stable id (`usr_…`), the same whichever way the user signs in. */
  id: string;
  email?: string;
  name?: string;
  picture?: string;
  /** What admins attached to the user, e.g. `{ roles: ['admin'] }`. Absent without claims. */
  claims?: Record<string, unknown>;
  /**
   * How this session was authenticated (RFC 8176): `pwd` (password), `google`, `github`, `otp` (the
   * authenticator app, on its own or as the second factor), e.g. `['pwd', 'otp']`. Present on a user that comes with a session.
   */
  amr?: string[];
  /**
   * The id of this session (`ses_…`), as the `user.session_ended` webhook names it: a backend that keeps a list of
   * ended sessions checks it. Present on a user that comes with a session, except one from before madAuth 0.7.5.
   */
  sessionId?: string;
  /**
   * Who acts as this user, when the session is an impersonation (see "Impersonation" in docs/server.md): the id of a
   * user with the role `impersonate`. Absent in every other session. Refuse sensitive actions when it is there.
   * `expiresAt` (milliseconds since 1970), when the impersonation ends, is only in madAuth's own answers.
   */
  actor?: { id: string; expiresAt?: number };
}

/** The longest name madAuth keeps: typed at sign-up or given by a provider; longer ones are cut. */
export const MAX_NAME_LENGTH = 100;

/**
 * A name as a user typed it or a provider (Google, GitHub, an OpenID Connect provider, Microsoft, Apple) gave it:
 * trimmed and cut to {@link MAX_NAME_LENGTH} characters, or undefined if there is none. Kept short so it fits every
 * webhook call (see webhook-size.test.ts) and the session.
 */
export function cutName(value: unknown, maxLength = MAX_NAME_LENGTH): string | undefined {
  // Control characters are no part of a name (and would take 6 bytes each in a webhook call's JSON).
  const name = typeof value === 'string' ? value.replace(/[\x00-\x1f\x7f]/g, '').trim() : '';
  return name ? name.slice(0, maxLength) : undefined;
}

/** The start of every API key, so a leaked one is recognisable, e.g. by secret scanning. */
export const API_KEY_PREFIX = 'madauth_';

/** The token of an `Authorization: Bearer …` header; undefined without one. */
export function bearerTokenOf(header: string | null | undefined): string | undefined {
  return header?.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : undefined;
}

/** Name of the cookie that holds the madAuth session JWT. */
export const SESSION_COOKIE = 'madauth_session';

/** JWT `typ` header of madAuth session tokens, so other madAuth tokens can't be used as a session. */
export const SESSION_TYP = 'madauth-session+jwt';

/**
 * Name of the cookie that holds the renewal token: it gets a new session when the old one has expired.
 * It is only sent to the madAuth server (Path=/auth, no Domain), never to app backends.
 */
export const RENEWAL_COOKIE = 'madauth_renewal';

/** JWT `typ` header of renewal tokens. Backends verify sessions by their `typ`, so they never accept one. */
export const RENEWAL_TYP = 'madauth-renewal+jwt';

/**
 * Name of the cookie that tells the web library when the session expires (seconds since 1970) and, by
 * being there, that it can be renewed. Scripts can read it; it holds no secret.
 */
export const EXPIRY_COOKIE = 'madauth_session_expires';

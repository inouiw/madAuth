// Sign-in through an enterprise connection (see enterprise.ts): finding the one of an address (/auth/sso/find), where
// its start link leads, and which user an address it vouches for signs in. The flow itself is the OpenID Connect
// providers' (routes/oidc.ts). See docs/enterprise-security.md.
import type { Context, Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { AppContext } from '../app.js';
import { addressForms, connectionFor, inDomains, isConnection, type Connection } from '../enterprise.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import { parseLoginUrl } from '../settings.js';
import { readToken, signToken } from '../tokens.js';
import { methodOf, toMadauthUser, type StoredUser } from '../users.js';
import { body, error } from './helpers.js';
import type { ProviderProfile } from './oauth.js';

/**
 * The address typed on the sign-in screen, for the identity provider's `login_hint`. It goes to the start route in a
 * cookie of that connection's routes, so no URL of madAuth's (and no access log) has it.
 */
const HINT_COOKIE = 'madauth_login_hint';
const HINT_TYP = 'madauth-login-hint+jwt';
const HINT_TTL = 5 * 60;
const MAX_HINT_LENGTH = 320;
const hintPath = ({ id }: Connection) => `/auth/providers/${id}`;

export function enterpriseRoutes(app: Hono, ctx: AppContext): void {
  /**
   * `{ email }` → `{ connection: { id, name } }`, the connection that is on and has the address's domain, or null.
   * It says nothing about the address itself: only the domain is looked at, never a user.
   */
  app.post('/auth/sso/find', async (c) => {
    const { email } = await body(c);
    if (!isValidEmail(email)) return error(c, 400, 'invalid_email', 'This is not a valid e-mail address.');
    const connection = connectionFor((await ctx.methods(c)).providers, email);
    if (!connection || !(await ctx.enabled(c, connection.id))) return c.json({ connection: null });
    const hint = await signToken(ctx.keys, ctx.config.issuer, HINT_TYP, { hint: email.trim() }, HINT_TTL);
    setCookie(c, HINT_COOKIE, hint, { path: hintPath(connection), httpOnly: true, secure: ctx.secure, sameSite: 'Lax', maxAge: HINT_TTL });
    return c.json({ connection: { id: connection.id, name: connection.name } });
  });
}

/** The `login_hint` of a connection's start: the start link's own, else the address {@link enterpriseRoutes} found the connection by, once: the next person here isn't asked for it. */
export async function loginHintOf(c: Context, ctx: AppContext, connection: Connection): Promise<string | undefined> {
  const cookie = getCookie(c, HINT_COOKIE);
  if (cookie) deleteCookie(c, HINT_COOKIE, { path: hintPath(connection), secure: ctx.secure });
  const given = c.req.query('login_hint');
  if (given) return given.length <= MAX_HINT_LENGTH ? given : undefined;
  const found = await readToken<{ hint?: unknown }>(ctx.keys, ctx.config.issuer, HINT_TYP, cookie);
  return typeof found?.hint === 'string' ? found.hint : undefined;
}

/**
 * Where a sign-in begun by a connection's start link ends: the page it asks for (`target_link_uri`, OpenID Connect Core,
 * section 4), if it is one of the apps', else the app's login page, which finds the user signed in.
 */
export async function startLinkTarget(c: Context, ctx: AppContext): Promise<URL | null> {
  const wanted = ctx.allowedUrl(c.req.query('target_link_uri'));
  if (wanted) return wanted;
  const { issuer, allowedOrigins } = ctx.config;
  const loginUrl = parseLoginUrl(await ctx.settings.loginUrl(), allowedOrigins);
  if (loginUrl) return new URL(loginUrl, issuer);
  const origin = allowedOrigins.includes(new URL(issuer).origin) ? issuer : allowedOrigins[0];
  return origin ? new URL('/', origin) : null;
}

export type ConnectionSignIn =
  | { ok: true; user: StoredUser }
  | { ok: false; error: 'sso_domain_mismatch' | 'sso_account_unconfirmed' | 'sso_sign_up_disabled' | 'email_taken' | 'signup_rejected' | 'temporarily_unavailable' | 'email_unverified' };

/**
 * The user behind an address the connection's identity provider vouches for (`profile`). Whoever registered the
 * connection's domains trusts it with them, so unlike another provider's account, this one joins the user who has the
 * address already, if that user confirmed it. Outside the domains it vouches for nothing: neither the address it tells,
 * nor the address of the user its account belongs to, may be in another domain. A new address gets an account while
 * the connection has `signUp`.
 */
export async function resolveConnectionUser(ctx: AppContext, connection: Connection, profile: ProviderProfile, locale: string | undefined): Promise<ConnectionSignIn> {
  const { users } = ctx;
  const { key, email, name } = profile;
  const refused = (code: Extract<ConnectionSignIn, { ok: false }>['error']) => ({ ok: false as const, error: code });
  if (!isValidEmail(email)) return refused('email_unverified');
  if (!inDomains(email, connection.domains)) return refused('sso_domain_mismatch');
  const checked = (user: StoredUser): ConnectionSignIn => {
    // The user changed their address, or the connection its domains, since the account was made.
    if (!inDomains(user.email, connection.domains)) return refused('sso_domain_mismatch');
    return user.emailVerified ? { ok: true, user } : refused('sso_account_unconfirmed');
  };

  const account = await users.findAccountByKey(key);
  const owner = account && (await users.findById(account.userId));
  if (account && owner) {
    const result = checked(owner);
    if (result.ok && account.email !== email) await users.updateAccount(account.id, { email });
    return result;
  }
  // Left behind by a deletion that did not finish: it would hold the key forever.
  if (account) await users.deleteAccount(account.id);

  // Twice at most: a user created between the lookup and the create is found the second time.
  for (const attempt of [1, 2]) {
    const existing = await findByAddress(ctx, email);
    if (existing) return joinUser(ctx, connection, checked(existing), profile);
    if (!connection.signUp) return refused('sso_sign_up_disabled');
    if (attempt === 1) {
      const check = await ctx.checkSignup({ email, name, locale, method: connection.id });
      if (!check.ok) return refused(check.reason === 'rejected' ? 'signup_rejected' : 'temporarily_unavailable');
    }
    const user = await users.createUser({ email, emailNormalized: normalizeEmail(email), name: name ?? null, emailVerified: true, account: { key, email } });
    if (user) return { ok: true, user };
  }
  return refused('temporarily_unavailable');
}

/** The user with the address, however its domain is spelled; the spelling given comes first. */
async function findByAddress(ctx: AppContext, email: string): Promise<StoredUser | null> {
  const found = await Promise.all(addressForms(email).map((form) => ctx.users.findByEmail(form)));
  return found.find((user) => user !== null) ?? null;
}

/**
 * Adds the connection's account to the existing user `found`, if they may sign in with it: `user.method_added`.
 * Refused (`email_taken`) when the user's account of a connection has another address by now: the company renamed them
 * and gave the address they still have here to someone else.
 */
async function joinUser(ctx: AppContext, connection: Connection, found: ConnectionSignIn, { key, email }: ProviderProfile): Promise<ConnectionSignIn> {
  if (!found.ok) return found;
  const { users } = ctx;
  const { user } = found;
  const before = await users.accounts(user.id);
  // One account of a connection per user. An earlier one with the same address is of no use any more: the company's
  // account was made anew (another `sub`), or the domain moved to this connection.
  const connections = (await ctx.methods()).providers.filter(isConnection).map((provider) => provider.id);
  const earlier = before.filter((account) => connections.includes(methodOf(account)));
  if (earlier.some((account) => account.email && !addressForms(account.email).includes(normalizeEmail(email)))) return { ok: false, error: 'email_taken' };
  if (!(await users.linkAccount(user.id, { key, email, primary: false }))) {
    // Two sign-ins at once: the account is there now, this user's if both found the same.
    const linked = await users.findAccountByKey(key);
    return linked?.userId === user.id ? found : { ok: false, error: 'temporarily_unavailable' };
  }
  await Promise.all(earlier.map((account) => users.deleteAccount(account.id)));
  await ctx.emit('user.method_added', { user: toMadauthUser(user), method: connection.id, email });
  return found;
}

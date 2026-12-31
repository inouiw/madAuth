// Sign-in with a generic OpenID Connect provider (the kind `oidc`, see providers.ts and oidc.ts, with its presets in
// oidc-presets.ts), Microsoft (the kind `microsoft`, see microsoft.ts) or Apple (the kind `apple`, see apple.ts): the
// authorization-code flow with PKCE, a nonce and a state, at /auth/providers/<id>/start and /callback. Facebook
// (facebook.ts) and X (x.ts) are OAuth 2.0 without OpenID Connect: the same routes, with the account from their
// APIs. A provider that tells no address hands over to /address, where the user types one. See "Providers" in
// docs/server.md.
import type { Context, Hono } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import type { AppContext } from '../app.js';
import { APPLE_CANCELLED, APPLE_ENDPOINTS, APPLE_SCOPES, appleProfile, appleUserName, exchangeAppleCode, verifyAppleIdToken } from '../apple.js';
import { microsoftEndpoints, microsoftProfile, verifyMicrosoftIdToken } from '../microsoft.js';
import { addressDisowned, isConnection } from '../enterprise.js';
import { addressOf, discoveryCache, exchangeCode, issuerNamed, suggestedAddress, verifyIdToken, type OidcEndpoints, type OidcTokens } from '../oidc.js';
import { rulesOf } from '../oidc-presets.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import { OIDC_SCOPES, isProviderMethodKind, providerOf, type StoredProvider } from '../providers.js';
import { readToken, signToken } from '../tokens.js';
import { SOCIAL_FLOWS, isSocialKind, type SocialKind } from '../social.js';
import { appleAccountKey, microsoftAccountKey, oidcAccountKey } from '../users.js';
import { localeOf } from '../webhooks.js';
import { appleCredentialsOf, encryptAppleGrant } from './apple.js';
import { createEmails } from './emails.js';
import { setConfirmation } from './email.js';
import { loginHintOf, resolveConnectionUser, startLinkTarget, type ConnectionSignIn } from './enterprise.js';
import { accepted, body, error, redirectTarget, signInAnswer, unavailable } from './helpers.js';
import {
  finishLink,
  pkceChallenge,
  redirectBack,
  redirectToAddress,
  redirectToConfirmation,
  resolveProviderUser,
  resolveUnconfirmedProviderUser,
  startOAuth,
  takeOAuthState,
  type OAuthProvider,
  type SignInResult,
} from './oauth.js';

/** Where a provider's routes are; its state cookie comes back to them only. */
const pathOf = (id: string) => `/auth/providers/${id}`;

/** The account an ID token is about: its key, and what the provider tells of its address and name. */
interface ProviderAccount {
  key: string;
  email?: string;
  /** Whether the provider vouches for `email`; an address it doesn't is confirmed by e-mail first. */
  verified: boolean;
  name?: string;
  /** Facebook, X: the profile picture, for the session. */
  picture?: string;
  /** Without an address: what the user is offered to type, see `suggestedAddress`. */
  suggestion?: string;
  /** Apple: the refresh token, encrypted, kept on the account for giving the authorization back (see routes/apple.ts). */
  secret?: string;
}

/**
 * The account the user signed in with but whose address they still type (`/address`): the provider told none. It
 * lives as long as the sign-in's state, and only goes to the provider's routes.
 */
const PENDING_COOKIE = 'madauth_pending_account';
const PENDING_TYP = 'madauth-pending-account+jwt';
const PENDING_TTL = 10 * 60;
const pendingCookie = (id: string, secure: boolean) => ({ path: pathOf(id), httpOnly: true, secure, sameSite: 'Strict' as const });
type PendingAccount = Pick<ProviderAccount, 'key' | 'name' | 'suggestion'> & { locale?: string };

/**
 * The name Apple sends beside the ID token, with the POST to the callback, at the first authorization only. It
 * waits in a cookie signed with the server's key for the GET the POST is turned into (see the POST route), so the
 * URL doesn't carry it.
 */
const NAME_COOKIE = 'madauth_provider_name';
const NAME_TYP = 'madauth-provider-name+jwt';
const NAME_TTL = 5 * 60;
const nameCookie = (id: string, secure: boolean) => ({ path: pathOf(id), httpOnly: true, secure, sameSite: 'Lax' as const });

export function oidcRoutes(app: Hono, ctx: AppContext): void {
  const fetchFn = ctx.config.oidcFetch ?? fetch;
  const endpointsOf = discoveryCache(fetchFn);
  const callbackUrl = (id: string) => `${ctx.config.issuer}${pathOf(id)}/callback`;
  // The confirmation e-mail for an address the provider doesn't vouch for; without it, such an address is refused.
  const emails = ctx.webhook && ctx.emailVerification ? createEmails(ctx, ctx.users, ctx.webhook) : null;

  /** The provider the route names (OpenID Connect, Microsoft, Apple, Facebook, X), or null: Google's and GitHub's routes are their own. */
  const providerOfRoute = async (c: Context): Promise<StoredProvider | null> => {
    const provider = providerOf(await ctx.methods(c), c.req.param('id') ?? '');
    return provider && isProviderMethodKind(provider.kind) ? provider : null;
  };
  /** How the shared sign-in code names it. */
  const asOAuthProvider = (provider: StoredProvider): OAuthProvider => ({ method: provider.id, name: provider.name });

  /** Where the provider's sign-in is: Microsoft's and Apple's endpoints are known, an OpenID Connect provider's are in its discovery document. */
  const endpointsFor = async (provider: StoredProvider): Promise<{ endpoints: OidcEndpoints } | { problem: string }> =>
    provider.kind === 'microsoft' ? { endpoints: microsoftEndpoints(provider.tenant!) } : provider.kind === 'apple' ? { endpoints: APPLE_ENDPOINTS } : endpointsOf(provider.issuer!);

  /**
   * The tokens for the callback's code: Apple's exchange authenticates with a client secret madAuth signs from the
   * provider's key (and has no PKCE); every other provider's with the stored secret and the PKCE verifier.
   */
  const tokensFor = async (provider: StoredProvider, endpoints: OidcEndpoints, code: string, verifier: string): Promise<(OidcTokens & { refreshToken?: string }) | null> => {
    if (provider.kind === 'apple') {
      const credentials = await appleCredentialsOf(ctx, provider);
      return credentials && exchangeAppleCode(credentials, { clientId: provider.clientId, code, redirectUri: callbackUrl(provider.id) }, fetchFn);
    }
    const clientSecret = await ctx.clientSecret(provider);
    const rules = rulesOf(provider.preset);
    // A preset may say how the provider takes the secret when its discovery document doesn't (LinkedIn), and that it has no PKCE.
    const endpointsWithAuth = rules.clientAuth ? { ...endpoints, clientAuth: rules.clientAuth } : endpoints;
    const exchange = { code, redirectUri: callbackUrl(provider.id), ...(rules.pkce ? { verifier } : {}) };
    return clientSecret ? exchangeCode(endpointsWithAuth, { clientId: provider.clientId, clientSecret }, exchange, fetchFn) : null;
  };

  /**
   * Facebook's or X's account for the callback's code: their code exchange (X's with the PKCE verifier) and their
   * API's profile, since neither gives an ID token. An address they don't confirm (Facebook's, always) is confirmed
   * by e-mail; none at all (an X account made with a phone number) is typed by the user.
   */
  const socialAccountOf = async (provider: StoredProvider, kind: SocialKind, code: string, verifier: string): Promise<ProviderAccount | { error: string }> => {
    const flow = SOCIAL_FLOWS[kind];
    const clientSecret = await ctx.clientSecret(provider);
    if (!clientSecret) return { error: 'verification_failed' };
    const token = await flow.exchange({ clientId: provider.clientId, clientSecret }, { code, redirectUri: callbackUrl(provider.id), verifier }, fetchFn);
    if (!token) return { error: 'verification_failed' };
    const result = await flow.profile(token, clientSecret, fetchFn);
    if (!result.ok) {
      console.error(`[madauth] The ${provider.name} account could not be read: ${result.reason}`);
      return { error: 'verification_failed' };
    }
    const { id, email, verified, name, picture } = result.profile;
    return { key: flow.accountKey(id), ...(email ? { email } : {}), verified: !!email && verified, ...(name ? { name } : {}), ...(picture ? { picture } : {}) };
  };

  /**
   * The name Apple's POST left for this sign-in (see {@link NAME_COOKIE}), or undefined. The cookie is used up
   * whatever happens next, and counts only when it was set for this very sign-in (its `state`): one planted by
   * another POST, or left by a sign-in that failed, names nobody.
   */
  const takeProviderName = async (c: Context, provider: StoredProvider, state: string): Promise<string | undefined> => {
    const named = await readToken<{ name?: unknown; state?: unknown }>(ctx.keys, ctx.config.issuer, NAME_TYP, getCookie(c, NAME_COOKIE));
    deleteCookie(c, NAME_COOKIE, nameCookie(provider.id, ctx.secure));
    return named?.state === state && typeof named.name === 'string' && named.name ? named.name : undefined;
  };

  /** The account behind the tokens of a code exchange, checked as the provider's kind needs; null if the ID token doesn't hold. `name` is what Apple's POST told. */
  const accountOf = async (provider: StoredProvider, endpoints: OidcEndpoints, tokens: OidcTokens & { refreshToken?: string }, nonce: string, name?: string): Promise<ProviderAccount | { error: string }> => {
    const keys = ctx.providerKeys(endpoints.jwksUri);
    if (provider.kind === 'apple') {
      const claims = await verifyAppleIdToken(tokens.idToken, { audiences: [provider.clientId], nonce, keys });
      if (!claims) return { error: 'verification_failed' };
      const secret = tokens.refreshToken ? await encryptAppleGrant(ctx.keys, { clientId: provider.clientId, refreshToken: tokens.refreshToken }) : undefined;
      const { email, verified } = appleProfile(claims);
      return { key: appleAccountKey(claims.sub), ...(email ? { email } : {}), verified, ...(name ? { name } : {}), ...(secret ? { secret } : {}) };
    }
    if (provider.kind === 'microsoft') {
      const claims = await verifyMicrosoftIdToken(tokens.idToken, { tenant: provider.tenant!, clientId: provider.clientId, nonce, keys });
      if (!claims) return { error: 'verification_failed' };
      return { key: microsoftAccountKey(claims.tid, claims.oid), ...microsoftProfile(claims) };
    }
    const claims = await verifyIdToken(tokens.idToken, { issuer: provider.issuer!, clientId: provider.clientId, nonce, keys, nonceRequired: rulesOf(provider.preset).nonceRequired });
    if (!claims) return { error: 'verification_failed' };
    const key = oidcAccountKey(provider.id, claims.sub!);
    const connection = isConnection(provider);
    const address = await addressOf(claims, { endpoints, accessToken: tokens.accessToken, trustEmail: connection ? 'unless-denied' : !!provider.trustEmail }, fetchFn);
    if (connection && 'email' in address) return { key, ...address, verified: address.verified && !addressDisowned(provider, claims) };
    // Neither the ID token nor the userinfo endpoint has an address: the user types one.
    if ('error' in address && address.error === 'email_unverified') {
      const name = typeof claims.name === 'string' && claims.name ? claims.name : undefined;
      const suggestion = suggestedAddress(claims);
      return { key, verified: false, ...(name ? { name } : {}), ...(suggestion ? { suggestion } : {}) };
    }
    if ('error' in address) return address;
    return { key, ...address };
  };

  /** The account behind the callback's code, by the provider's kind: Facebook's and X's from their APIs, the others' from the ID token. */
  const callbackAccount = async (provider: StoredProvider, { code, iss }: { code: string; iss?: string }, verifier: string, nonce: string, name?: string): Promise<ProviderAccount | { error: string }> => {
    if (isSocialKind(provider.kind)) return socialAccountOf(provider, provider.kind, code, verifier);
    const found = await endpointsFor(provider);
    if ('problem' in found) return { error: 'temporarily_unavailable' };
    if (provider.kind === 'oidc' && !issuerNamed(found.endpoints, iss)) return { error: 'verification_failed' };
    const tokens = await tokensFor(provider, found.endpoints, code, verifier);
    if (!tokens) return { error: 'verification_failed' };
    return accountOf(provider, found.endpoints, tokens, nonce, name);
  };

  app.get('/auth/providers/:id/start', async (c) => {
    const provider = await providerOfRoute(c);
    if (!provider) return c.notFound();
    const connection = isConnection(provider);
    const returnTo = c.req.query('return_to');
    // Without a page to return to, a connection's start is its start link: a login begun by a third party, e.g. a tile
    // on the company's dashboard (OpenID Connect Core, section 4). It starts the normal flow, whoever sent the browser.
    const startLink = connection && returnTo === undefined;
    const iss = c.req.query('iss');
    if (startLink && iss !== undefined && iss !== provider.issuer) return c.text('iss is not the issuer of this connection', 400);
    const returnUrl = startLink ? await startLinkTarget(c, ctx) : ctx.allowedUrl(returnTo);
    if (!returnUrl) return c.text('return_to must be an absolute URL whose origin is in ALLOWED_ORIGINS', 400);
    const back = redirectBack(c, returnUrl.href, provider.id);
    // The browser is on its way from the app: a method that is off sends it back there, with the error.
    if (!(await ctx.enabled(c, provider.id))) return back('method_disabled');
    // A connection joins the user of its address by itself, and never one of another address.
    if (connection && c.req.query('link') !== undefined) return back('method_disabled');
    if (isSocialKind(provider.kind)) {
      const oauth = await startOAuth(c, ctx, pathOf(provider.id), returnUrl);
      if ('error' in oauth) return back(oauth.error);
      const request = { clientId: provider.clientId, redirectUri: callbackUrl(provider.id), state: oauth.state, codeChallenge: await pkceChallenge(oauth.verifier) };
      return c.redirect(SOCIAL_FLOWS[provider.kind].authorizeUrl(request), 302);
    }
    const found = await endpointsFor(provider);
    if ('problem' in found) {
      console.error(`[madauth] The OpenID Connect provider "${provider.id}" can't be reached: ${found.problem}`);
      return back('temporarily_unavailable');
    }
    // With `link=1`, the signed-in user adds the provider to their methods.
    const oauth = await startOAuth(c, ctx, pathOf(provider.id), returnUrl);
    if ('error' in oauth) return back(oauth.error);
    const url = new URL(found.endpoints.authorizationEndpoint);
    // Apple has its own scopes, answers with a POST (form_post, which it demands for them) and knows no PKCE; nor
    // do some presets' providers (LinkedIn, Slack).
    const pkce = { code_challenge: await pkceChallenge(oauth.verifier), code_challenge_method: 'S256' };
    const params =
      provider.kind === 'apple'
        ? { scope: APPLE_SCOPES.join(' '), response_mode: 'form_post' }
        : { scope: [...OIDC_SCOPES, ...(provider.scopes ?? [])].join(' '), ...(rulesOf(provider.preset).pkce ? pkce : {}) };
    const hint = isConnection(provider) ? await loginHintOf(c, ctx, provider) : undefined;
    for (const [name, value] of Object.entries({
      client_id: provider.clientId,
      redirect_uri: callbackUrl(provider.id),
      response_type: 'code',
      state: oauth.state,
      nonce: oauth.nonce,
      ...params,
      ...(hint ? { login_hint: hint } : {}),
    })) {
      url.searchParams.set(name, value);
    }
    return c.redirect(url.href, 302);
  });

  /**
   * Apple's answer: a POST from Apple's site with the code, the state and, the first time, the user's name. A
   * cross-site POST brings no `SameSite=Lax` cookie, so the state cookie isn't here: the POST only keeps the name
   * in a cookie of its own and sends the browser on to the GET callback with the code and the state, where the
   * state cookie arrives as it does from every other provider. Nothing is checked or stored here; the name's
   * cookie carries the `state`, so the GET takes the name only for the sign-in it came with.
   */
  app.post('/auth/providers/:id/callback', async (c) => {
    const provider = await providerOfRoute(c);
    if (provider?.kind !== 'apple') return c.notFound();
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const name = appleUserName(form.user);
    if (name && typeof form.state === 'string') {
      setCookie(c, NAME_COOKIE, await signToken(ctx.keys, ctx.config.issuer, NAME_TYP, { name, state: form.state }, NAME_TTL), { ...nameCookie(provider.id, ctx.secure), maxAge: NAME_TTL });
    }
    const url = new URL(callbackUrl(provider.id));
    for (const key of ['code', 'state', 'error']) {
      if (typeof form[key] === 'string' && form[key]) url.searchParams.set(key, form[key] as string);
    }
    return c.redirect(url.href, 303);
  });

  app.get('/auth/providers/:id/callback', async (c) => {
    const provider = await providerOfRoute(c);
    if (!provider) return c.notFound();
    const oauth = await takeOAuthState(c, ctx, pathOf(provider.id));
    if (!oauth) return c.text('Sign-in expired or was started in another browser. Please try again.', 400);
    // Facebook sends the browser to the callback with `#_=_`, which it would keep on a redirect without a fragment.
    const back = redirectBack(c, oauth.returnTo, provider.id, provider.kind === 'facebook');
    // Used up whatever follows, so it never names the next sign-in's user.
    const name = provider.kind === 'apple' ? await takeProviderName(c, provider, oauth.state) : undefined;
    if (!(await ctx.enabled(c, provider.id))) return back('method_disabled');

    const refused = c.req.query('error');
    if (refused) return back(refused === 'access_denied' || refused === APPLE_CANCELLED ? 'cancelled' : 'verification_failed');
    const code = c.req.query('code');
    if (!code || c.req.query('state') !== oauth.state) return back('verification_failed');
    const account = await callbackAccount(provider, { code, iss: c.req.query('iss') }, oauth.verifier, oauth.nonce, name);
    if ('error' in account) return back(account.error);

    // Linking takes the account by its id, whatever its address, or without one: the signed-in user is the proof. Never
    // for a connection, which has no link flow: one begun while the id was another provider's ends here.
    if (isConnection(provider) && oauth.link) return back('method_disabled');
    const linked = await finishLink(c, ctx, asOAuthProvider(provider), oauth, { key: account.key, ...(account.email ? { email: account.email } : {}), ...(account.secret ? { secret: account.secret } : {}) });
    if (linked) return linked;
    /** Signs the resolved user in, or goes on with their second step; or sends the browser back with the error. */
    const signIn = async (resolved: SignInResult | ConnectionSignIn) => {
      if (!resolved.ok) return back(resolved.error);
      const known = { ...(account.name ? { name: account.name } : {}), ...(account.picture ? { picture: account.picture } : {}) };
      const step = await ctx.secondStep(c, resolved.user, [provider.id], provider.id, account.name || account.picture ? known : undefined);
      if ('disabled' in step) return back('method_disabled');
      // The app continues with the second step (a code, or a setup); the challenge cookie is set.
      if ('next' in step) return back(undefined, step.next, step.factors);
      return back();
    };
    const profileWith = (email: string) => ({ key: account.key, email, ...(account.name ? { name: account.name } : {}), ...(account.secret ? { secret: account.secret } : {}) });
    if (isConnection(provider)) {
      // Refused as it is: an address the company's identity provider doesn't vouch for isn't confirmed by e-mail instead.
      if (!account.email || !account.verified) return back('email_unverified');
      return signIn(await resolveConnectionUser(ctx, provider, profileWith(account.email), oauth.locale));
    }
    if (account.email && account.verified) return signIn(await resolveProviderUser(ctx, asOAuthProvider(provider), profileWith(account.email), oauth.locale));
    if (!account.email) {
      // A returning account needs no address: its user is known.
      const known = await ctx.users.findAccountByKey(account.key);
      const user = known && (await ctx.users.findById(known.userId));
      if (user?.emailVerified) return signIn({ ok: true, user });
      if (!emails) return back('email_unverified');
      const pending: PendingAccount = { key: account.key, ...(account.name ? { name: account.name } : {}), ...(account.suggestion ? { suggestion: account.suggestion } : {}), ...(oauth.locale ? { locale: oauth.locale } : {}) };
      setCookie(c, PENDING_COOKIE, await signToken(ctx.keys, ctx.config.issuer, PENDING_TYP, { ...pending }, PENDING_TTL), { ...pendingCookie(provider.id, ctx.secure), maxAge: PENDING_TTL });
      return redirectToAddress(c, oauth.returnTo, provider.id);
    }
    if (!emails) return back('email_unverified');
    const unconfirmed = await resolveUnconfirmedProviderUser(ctx, asOAuthProvider(provider), profileWith(account.email), oauth.locale);
    if (unconfirmed.ok !== 'confirm') return signIn(unconfirmed);
    // The address is proven by the e-mail's link or code before the account signs anyone in.
    if (!(await emails.sendLinkEmail(unconfirmed.user, 'verify', new URL(oauth.returnTo), oauth.locale))) return back('temporarily_unavailable');
    await setConfirmation(c, ctx, unconfirmed.user.id);
    return redirectToConfirmation(c, oauth.returnTo, provider.id, unconfirmed.user.email);
  });

  /** The account whose address the user types now (see {@link PENDING_COOKIE}), or null when its sign-in expired. */
  const pendingOf = async (c: Context): Promise<PendingAccount | null> => {
    const claims = await readToken<PendingAccount & Record<string, unknown>>(ctx.keys, ctx.config.issuer, PENDING_TYP, getCookie(c, PENDING_COOKIE));
    if (typeof claims?.key !== 'string') return null;
    return {
      key: claims.key,
      ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
      ...(typeof claims.suggestion === 'string' ? { suggestion: claims.suggestion } : {}),
      ...(typeof claims.locale === 'string' ? { locale: claims.locale } : {}),
    };
  };
  const expired = (c: Context, provider: StoredProvider) => error(c, 400, 'challenge_expired', `The sign-in with ${provider.name} expired. Please sign in again.`);

  // What the dialog offers to type: `{ suggestion }`, the address the provider hinted at, or null.
  app.get('/auth/providers/:id/address', async (c) => {
    const provider = await providerOfRoute(c);
    if (!provider || isConnection(provider)) return c.notFound();
    const pending = await pendingOf(c);
    if (!pending) return expired(c, provider);
    return c.json({ suggestion: pending.suggestion ?? null });
  });

  /**
   * The address the user typed for the pending account: `{ email, redirectTo }` → 202, and the confirmation e-mail
   * proves it, as for a sign-up with a password (the code goes to `/auth/email/verify` with the address). The answer
   * is the same for every address: the owner of one that signs in another way gets `email.send_already_registered`.
   */
  app.post('/auth/providers/:id/address', async (c) => {
    const provider = await providerOfRoute(c);
    // A connection's address is never typed: the company's identity provider tells it.
    if (!provider || isConnection(provider)) return c.notFound();
    if (!(await ctx.enabled(c, provider.id))) return error(c, 403, 'method_disabled', 'This way of signing in is switched off.');
    const pending = await pendingOf(c);
    if (!pending || !emails) return expired(c, provider);
    const data = await body(c);
    const target = redirectTarget(ctx, c, data.redirectTo);
    if (target instanceof Response) return target;
    if (!isValidEmail(data.email)) return error(c, 400, 'invalid_email', 'This is not a valid e-mail address.');
    const email = data.email.trim();
    const locale = localeOf(data.locale) ?? pending.locale;
    // The account waits for another address the user typed before (a typo, say): this one replaces it. The
    // unconfirmed sign-up stays behind without the account, as an abandoned one does.
    const known = await ctx.users.findAccountByKey(pending.key);
    const waiting = known && (await ctx.users.findById(known.userId));
    if (known && waiting && !waiting.emailVerified && waiting.emailNormalized !== normalizeEmail(email)) await ctx.users.deleteAccount(known.id);
    const resolved = await resolveUnconfirmedProviderUser(ctx, asOAuthProvider(provider), { key: pending.key, email, ...(pending.name ? { name: pending.name } : {}) }, locale);
    const done = (answer: Response) => {
      deleteCookie(c, PENDING_COOKIE, pendingCookie(provider.id, ctx.secure));
      return answer;
    };
    if (resolved.ok === 'confirm') {
      return (await emails.sendLinkEmail(resolved.user, 'verify', target, locale)) ? done(accepted(c)) : unavailable(c);
    }
    // The account signs its user in meanwhile (a sign-up confirmed in another tab).
    if (resolved.ok) return done(signInAnswer(c, await ctx.secondStep(c, resolved.user, [provider.id], provider.id)));
    if (resolved.error === 'other_method') {
      const owner = await ctx.users.findByEmail(normalizeEmail(email));
      if (owner && !(await emails.sendAccountEmail(owner, 'email.send_already_registered', target, locale))) return unavailable(c);
      return done(accepted(c));
    }
    if (resolved.error === 'signup_rejected') return error(c, 403, 'signup_rejected', resolved.message);
    return unavailable(c);
  });
}

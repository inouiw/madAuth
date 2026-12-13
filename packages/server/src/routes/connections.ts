// The user's side of third-party clients (chat apps): the app's consent page reads what a waiting authorization asks
// for and answers the user's choice, and the user lists their connections and ends one. The authorization itself is
// in oidc-endpoints.ts. See "Chat apps and other third-party clients" in docs/server.md.
import type { Context, Hono } from 'hono';
import type { AppContext } from '../app.js';
import type { ScopeCatalog } from '../api-keys.js';
import { PENDING_AUTHORIZATION_TTL_MS, connectionInfo, type Connections, type StoredPendingAuthorization } from '../connections.js';
import { body, error, noSession, reauthRequired } from './helpers.js';
import { CONSENT_SIGN_IN_MS, OIDC_PATH } from './oidc-endpoints.js';

/** What the OpenID Connect scopes give a client, for the consent page; the app's scopes describe themselves. */
const OIDC_SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: 'Know who you are',
  offline_access: 'Stay connected until you disconnect it',
  profile: 'See your name',
  email: 'See your e-mail address',
};

const consentNotFound = (c: Context): Response => error(c, 404, 'consent_not_found', 'This request is unknown, expired or was answered already. Start again in the app that asked.');

export function connectionRoutes(app: Hono, ctx: AppContext, connections: Connections, catalog: ScopeCatalog): void {
  const { issuer } = ctx.config;

  // What the client asks for, for the consent page: its name and host, where the browser goes back to, and the scopes.
  app.post('/auth/consent/lookup', async (c) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const pending = await connections.findPending((await body(c)).id, signIn.user.id);
    if (!pending) return consentNotFound(c);
    const { scopes } = await catalog.all();
    const params = JSON.parse(pending.params) as Record<string, string>;
    return c.json({
      id: pending.id,
      client: { id: pending.clientId, name: pending.clientName, host: new URL(pending.clientId).hostname, logoUri: pending.logoUri },
      redirectUri: params.redirect_uri,
      scopes: pending.scope.split(' ').map((name) => ({ name, description: OIDC_SCOPE_DESCRIPTIONS[name] ?? scopes.find((s) => s.name === name)?.description ?? name })),
      expiresAt: pending.expiresAt,
    });
  });

  /** The user's waiting authorization, taken so it is answered once; or the answer when there is none. */
  const take = async (c: Context, needsRecentSignIn: boolean): Promise<{ pending: StoredPendingAuthorization; sessionVersion: number } | Response> => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const { id } = await body(c);
    if (!(await connections.findPending(id, signIn.user.id))) return consentNotFound(c);
    // The authorization asked for a sign-in within CONSENT_SIGN_IN_MS, and waits at most PENDING_AUTHORIZATION_TTL_MS.
    if (needsRecentSignIn && (signIn.signedInAt === null || Date.now() - signIn.signedInAt > CONSENT_SIGN_IN_MS + PENDING_AUTHORIZATION_TTL_MS)) return reauthRequired(c);
    const pending = await connections.takePending(id, signIn.user.id);
    return pending ? { pending, sessionVersion: signIn.stored.sessionVersion } : consentNotFound(c);
  };

  // The user allows it: the consent is kept, and the browser goes back to the authorization, which now issues the code.
  app.post('/auth/consent/approve', async (c) => {
    const taken = await take(c, true);
    if (taken instanceof Response) return taken;
    const { pending, sessionVersion } = taken;
    const granted = await connections.grant(pending.userId, pending.clientId, pending.clientName, pending.scope.split(' '), sessionVersion);
    // Other answers changed the consent meanwhile: this request is used up, so the user starts again.
    if (!granted) return consentNotFound(c);
    const params = JSON.parse(pending.params) as Record<string, string>;
    const back = new URL(`${issuer}${OIDC_PATH}authorize`);
    // Asked and answered: the way back asks for neither consent nor a sign-in again.
    for (const [key, value] of Object.entries(params)) if (key !== 'prompt' && key !== 'max_age') back.searchParams.set(key, value);
    return c.json({ redirectTo: back.toString() });
  });

  // The user cancels: the client gets `access_denied` (RFC 6749, section 4.1.2.1), with its state and the issuer.
  app.post('/auth/consent/deny', async (c) => {
    const taken = await take(c, false);
    if (taken instanceof Response) return taken;
    const params = JSON.parse(taken.pending.params) as Record<string, string>;
    const back = new URL(params.redirect_uri);
    back.searchParams.set('error', 'access_denied');
    back.searchParams.set('error_description', 'The user denied the request.');
    if (params.state !== undefined) back.searchParams.set('state', params.state);
    back.searchParams.set('iss', issuer);
    return c.json({ redirectTo: back.toString() });
  });

  // The chat apps the user connected, oldest first.
  app.get('/auth/connections', async (c) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const list = await connections.list(signIn.user.id, signIn.stored.sessionVersion);
    return c.json({ connections: list.map(connectionInfo) });
  });

  // Ending a connection takes no recent sign-in: it only takes access away.
  app.post('/auth/connections/revoke', async (c) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    const { id } = await body(c);
    const revoked = typeof id === 'string' ? await connections.revoke(signIn.user.id, id) : null;
    return revoked ? c.json({}) : error(c, 404, 'connection_not_found', 'There is no such connection, or it has ended already.');
  });
}

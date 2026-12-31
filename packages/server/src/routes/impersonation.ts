// Starting and ending an impersonation (see impersonation.ts): POST /auth/impersonation/start and /end.
import type { Context, Hono } from 'hono';
import type { AppContext } from '../app.js';
import { IMPERSONATE_ROLE, MAX_REASON_LENGTH, mayImpersonate, parseReason, protectedFromImpersonation } from '../impersonation.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import { toMadauthUser, type StoredUser } from '../users.js';
import { cutName } from '../user.js';
import { WEBHOOK_TIMEOUT_MS, localeOf } from '../webhooks.js';
import { body, error, isRecent, noSession, reauthRequired, unavailable, type Body } from './helpers.js';

/** The host of the app that asked, as the e-mails name the site. */
const siteOf = (ctx: AppContext, c: Context): string => {
  const origin = c.req.header('origin');
  return new URL(origin && URL.canParse(origin) ? origin : ctx.config.issuer).host;
};

export function impersonationRoutes(app: Hono, ctx: AppContext, ttlSeconds: number): void {
  /** The user a request names, by `userId` or `email`; or the answer. */
  const targetOf = async (c: Context, { userId, email }: Body): Promise<StoredUser | Response> => {
    if (typeof userId === 'string' && userId) {
      return (await ctx.users.findById(userId)) ?? error(c, 404, 'user_not_found', 'No user has this id.');
    }
    if (!isValidEmail(email)) return error(c, 400, 'invalid_email', 'This is not a valid e-mail address.');
    return (await ctx.users.findByEmail(normalizeEmail(email))) ?? error(c, 404, 'user_not_found', 'No user has this e-mail address.');
  };

  /** Tells the user by e-mail, if the receiver takes the type: whether an e-mail went out, or null if it failed. */
  const notify = async (user: StoredUser, data: Record<string, unknown>): Promise<boolean | null> => {
    if (!ctx.webhook?.wants('email.send_impersonated')) {
      console.warn(`[madauth] The impersonation of ${user.id} starts without an e-mail to them: WEBHOOK_EVENTS has no email.send_impersonated.`);
      return false;
    }
    const mail = { to: user.email, user: { id: user.id, name: cutName(user.name) }, ...data };
    const result = await ctx.webhook.call('email.send_impersonated', mail, WEBHOOK_TIMEOUT_MS);
    if (!result.ok) console.error(`[madauth] Webhook "email.send_impersonated" for ${user.email} failed: ${result.reason}`);
    return result.ok || null;
  };

  // The user is told before the session starts, and without that nothing starts: nobody is impersonated unnoticed.
  app.post('/auth/impersonation/start', async (c) => {
    const signIn = await ctx.currentSignIn(c);
    if (!signIn) return noSession(c);
    if (!mayImpersonate(signIn.stored)) return error(c, 403, 'forbidden', `Only users with the role "${IMPERSONATE_ROLE}" can impersonate others.`);
    // Without the renewal token of their own session, there would be none to come back to.
    if (!(await isRecent(ctx, signIn)) || !(await ctx.hasRenewal(c, signIn))) return reauthRequired(c);
    const data = await body(c);
    const reason = parseReason(data.reason);
    if (reason === null) return error(c, 400, 'invalid_options', `reason must be a text of at most ${MAX_REASON_LENGTH} characters.`);
    const target = await targetOf(c, data);
    if (target instanceof Response) return target;
    const refused = protectedFromImpersonation(target);
    if (refused) return error(c, 403, 'user_not_impersonable', refused);

    const startedAt = Date.now();
    const expiresAt = (Math.floor(startedAt / 1000) + ttlSeconds) * 1000;
    const about = { ...(reason ? { reason } : {}), startedAt, expiresAt };
    const notified = await notify(target, { ...about, site: siteOf(ctx, c), locale: localeOf(data.locale) });
    if (notified === null) return unavailable(c);
    const user = await ctx.startImpersonation(c, signIn, target, expiresAt);
    // In the log as well: a server without a receiver for user.impersonated must be able to tell who it was.
    console.log(`[madauth] Impersonation: ${signIn.user.id} acts as ${target.id} until ${new Date(expiresAt).toISOString()} (session ${user.sessionId}).`);
    await ctx.emit('user.impersonated', { user: toMadauthUser(target), by: signIn.stored.emailNormalized, actorId: signIn.user.id, session: { id: user.sessionId }, ...about });
    return c.json({ user, notified });
  });

  // Also when it has ended meanwhile: whoever's own session there is at this browser goes on.
  app.post('/auth/impersonation/end', async (c) => {
    await ctx.endImpersonation(c);
    const user = await ctx.currentUser(c);
    return user ? c.json({ user }) : noSession(c);
  });
}

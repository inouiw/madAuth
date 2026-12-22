// Changing the address: a user who signed in within the last two minutes asks for a new one, and only the link or
// the code sent to it makes the change; the former address is told. See "Changing the address" in
// docs/sign-in-methods.md.
import type { Context, Hono } from 'hono';
import type { AppContext } from '../app.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import { isUnprovenSignUp, toMadauthUser, type StoredUser, type Users } from '../users.js';
import { localeOf, type WebhookClient } from '../webhooks.js';
import { MAIL_INTERVAL_MS, createEmails, type Consumed } from './emails.js';
import { accepted, body, error, noSession, recentUser, redirectTarget, unavailable, type Body } from './helpers.js';

export const emailTaken = (c: Context): Response => error(c, 409, 'email_taken', 'Another account has this address.');

/**
 * Whether the address can become `user`'s: it is free, or theirs already, or a sign-up nobody finished holds it,
 * which then goes (proving the inbox wins over a sign-up that never did, as for a sign-up).
 */
export async function claimAddress(users: Users, user: StoredUser, emailNormalized: string): Promise<boolean> {
  const holder = await users.findByEmail(emailNormalized);
  return !holder || holder.id === user.id || (await users.dropUnprovenSignUp(holder));
}

/** What a link or code of an address change resolved to: the user and the new address, or why not. */
type ChangeConsumed = Consumed & { email: string | null };

/**
 * The change `{ token }` (the link, at any browser) or `{ code }` belongs to. A code counts only for the user
 * signed in at this browser, who asked for it: it carries no address to find the change by.
 */
async function consumeChange(c: Context, ctx: AppContext, data: Body): Promise<ChangeConsumed | Response> {
  if (typeof data.token === 'string' && data.token) {
    const link = await ctx.users.consumeLink(data.token, 'change');
    return { userId: link?.userId ?? null, email: link?.email ?? null, via: 'link' };
  }
  const signedIn = await ctx.currentSignIn(c);
  if (!signedIn) return noSession(c);
  if (typeof data.code !== 'string') return { userId: null, email: null, via: 'code' };
  const result = await ctx.users.consumeCode(signedIn.stored, 'change', data.code.replace(/\s/g, ''));
  return { ...result, email: result.email ?? null, via: 'code' };
}

export function emailChangeRoutes(app: Hono, ctx: AppContext, users: Users, webhook: WebhookClient): void {
  const emails = createEmails(ctx, users, webhook);

  /**
   * `{ email, redirectTo, locale? }` → 202: the link and code go to the new address. The answer is the same when
   * another account has the address: its owner gets `email.send_already_registered` instead, so nobody learns
   * here which addresses have an account. One request a minute, counted with the user's other e-mails: unlike a
   * sign-up's, this limit is the signed-in user's own, so it is said (`429 too_soon`) instead of sending nothing.
   */
  app.post('/auth/email/change', async (c) => {
    const user = await recentUser(c, ctx);
    if (user instanceof Response) return user;
    const data = await body(c);
    const target = redirectTarget(ctx, c, data.redirectTo);
    if (target instanceof Response) return target;
    if (!isValidEmail(data.email)) return error(c, 400, 'invalid_email', 'This is not a valid e-mail address.');
    const email = data.email.trim();
    const emailNormalized = normalizeEmail(email);
    if (emailNormalized === user.emailNormalized) return error(c, 400, 'same_email', 'This is your address already.');
    if (Date.now() - user.lastMailAt < MAIL_INTERVAL_MS) {
      return error(c, 429, 'too_soon', 'An e-mail was sent to you less than a minute ago: wait a minute, then ask again.');
    }
    const locale = localeOf(data.locale);

    const holder = await users.findByEmail(emailNormalized);
    if (holder && !isUnprovenSignUp(holder)) {
      if (!(await emails.sendAccountEmail(holder, 'email.send_already_registered', target, locale))) return unavailable(c);
      // Counted for the user as the link would be, so the next request answers alike either way.
      await users.updateUser(user.id, { lastMailAt: Date.now() });
      return accepted(c);
    }
    return (await emails.sendLinkEmail(user, 'change', target, locale, email)) ? accepted(c) : unavailable(c);
  });

  /**
   * `{ token }` or `{ code }`, with `redirectTo` (the page the former address's notice names) → `{ email }`: the
   * user's address is the new one, confirmed. Their sessions go on; the one at this browser shows the new address at
   * once, the others at their next check.
   */
  app.post('/auth/email/change/confirm', async (c) => {
    const data = await body(c);
    const target = redirectTarget(ctx, c, data.redirectTo);
    if (target instanceof Response) return target;
    const consumed = await consumeChange(c, ctx, data);
    if (consumed instanceof Response) return consumed;
    const user = consumed.userId ? await users.findById(consumed.userId) : null;
    if (!user || !consumed.email) return emails.invalidVerification(c, consumed);

    const email = consumed.email;
    const emailNormalized = normalizeEmail(email);
    if (emailNormalized !== user.emailNormalized) {
      // Another account may have taken the address since it was asked for.
      if (!(await claimAddress(users, user, emailNormalized)) || !(await users.changeEmail(user, email, emailNormalized, true))) return emailTaken(c);
      // Links and codes sent to the former address stop working: a reset link there must not set a password now.
      await users.clearVerifications(user.id);
      const changed: StoredUser = { ...user, email, emailNormalized, emailVerified: true };
      // A notice the receiver can't take is logged; the change stands.
      await emails.sendChangedNotice(changed, user.email, target, localeOf(data.locale));
      await ctx.emit('user.email_changed', { user: toMadauthUser(changed), previousEmail: user.email, via: consumed.via });
    }
    // Reads the session again, so its cookies carry the new address.
    await ctx.currentSignIn(c);
    return c.json({ email });
  });
}

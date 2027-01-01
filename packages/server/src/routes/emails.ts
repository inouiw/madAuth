// The e-mails of the sign-in methods that use an address: confirmation links and codes, password resets,
// sign-in links, address changes, and the notes to an address's owner. Shared by the e-mail, password,
// authenticator, e-mail link and address change routes.
import type { Context } from 'hono';
import type { AppContext } from '../app.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import { cutName } from '../user.js';
import { signInPredicate } from '../settings.js';
import type { CodeResult, StoredUser, Users, VerificationPurpose } from '../users.js';
import { WEBHOOK_TIMEOUT_MS, type WebhookClient, type WebhookType } from '../webhooks.js';
import { error, type Body } from './helpers.js';

/** At most one e-mail per account in this time, so nobody can flood an inbox through madAuth. */
export const MAIL_INTERVAL_MS = 60 * 1000;
export const VERIFY_TTL_MS = 24 * 60 * 60 * 1000;
export const RESET_TTL_MS = 30 * 60 * 1000;
/** A sign-in link lets whoever has it in: it is short-lived, like a reset link. */
export const SIGNIN_TTL_MS = 15 * 60 * 1000;
/** The link that confirms a new address only works for the user who asked for it: it lives as long as a confirmation's. */
export const CHANGE_TTL_MS = VERIFY_TTL_MS;

/** Hash parameters that carry e-mail link tokens to the app (`<redirectTo>#madauth_verify=<token>`). */
export const VERIFY_LINK_PARAM = 'madauth_verify';
export const RESET_LINK_PARAM = 'madauth_reset';
export const SIGNIN_LINK_PARAM = 'madauth_signin';
export const CHANGE_LINK_PARAM = 'madauth_change';

/** The purposes that send a link (and a code) by e-mail; SMS codes are sent by routes/sms.ts. */
export type LinkPurpose = Exclude<VerificationPurpose, 'sms' | 'passkey' | 'hint'>;

/** How long each kind of link lives, how it reaches the app, and which e-mail carries it. */
const LINKS: Record<LinkPurpose, { ttl: number; param: string; type: WebhookType }> = {
  verify: { ttl: VERIFY_TTL_MS, param: VERIFY_LINK_PARAM, type: 'email.send_verification' },
  reset: { ttl: RESET_TTL_MS, param: RESET_LINK_PARAM, type: 'email.send_password_reset' },
  signin: { ttl: SIGNIN_TTL_MS, param: SIGNIN_LINK_PARAM, type: 'email.send_signin_link' },
  change: { ttl: CHANGE_TTL_MS, param: CHANGE_LINK_PARAM, type: 'email.send_email_change' },
};

/** What a link or code resolved to: the user, or why not. */
export type Consumed = Partial<CodeResult> & { userId: string | null; via: 'link' | 'code' };

export interface Emails {
  /**
   * Hands an e-mail to the webhook, at most one per account and minute (within that minute nothing is sent,
   * and the answer is the same). Resolves to false if the webhook did not take it over.
   */
  sendEmail(user: StoredUser, type: WebhookType, data: Record<string, unknown>): Promise<boolean>;
  /**
   * Issues a verification, reset or sign-in and sends its link and code. For an address change (`newEmail`), they go
   * to the new address, which the verification keeps until they are used.
   */
  sendLinkEmail(user: StoredUser, purpose: LinkPurpose, target: URL, locale?: string, newEmail?: string): Promise<boolean>;
  /**
   * Tells the user's former address that it no longer belongs to the account (`email.send_email_changed`), if the
   * receiver takes that type. Not limited to one e-mail a minute: it follows the confirmation of the new address,
   * which went out just before, and each one takes a new inbox's proof. Resolves to false if the webhook did not take it over.
   */
  sendChangedNotice(user: StoredUser, previousEmail: string, target: URL, locale?: string): Promise<boolean>;
  /**
   * Tells the owner of an address about the account it has and how it signs in: after a sign-up with it
   * (`email.send_already_registered`), a "forgot password" for a user without a password
   * (`email.send_password_reset_no_password`), or when they ask how they sign in (`email.send_sign_in_hint`).
   * All are optional for the receiver: without the type in its list nothing is sent, and the answer is
   * the same. Resolves to false if the webhook did not take the e-mail over.
   */
  sendAccountEmail(
    user: StoredUser,
    type: 'email.send_already_registered' | 'email.send_password_reset_no_password' | 'email.send_sign_in_hint',
    target: URL,
    locale?: string,
  ): Promise<boolean>;
  /**
   * Tells an address that nobody signs in with it (`email.send_no_account`), if the receiver takes that type:
   * `user` is the sign-up nobody finished that holds it, or null for an address madAuth doesn't know. One e-mail a
   * minute per address, counted with the user's other e-mails, or noted for an unknown address. Resolves to false
   * if the webhook did not take the e-mail over.
   */
  sendNoAccountEmail(email: string, user: StoredUser | null, target: URL, locale?: string): Promise<boolean>;
  /** Resolves the user from `{ token }` (an e-mail link) or `{ email, code }`; null if invalid, expired or used. */
  consume(data: Body, purpose: LinkPurpose): Promise<Consumed>;
  /** The answer when a link or code did not resolve to a user. */
  invalidVerification(c: Context, consumed: Consumed): Response;
}

export function createEmails(ctx: AppContext, users: Users, webhook: WebhookClient): Emails {
  /** Hands an e-mail to the webhook, to the user's address unless `to` says otherwise. */
  const deliver = async (user: StoredUser, type: WebhookType, data: Record<string, unknown>, to = user.email): Promise<boolean> => {
    const result = await webhook.call(type, { to, user: { id: user.id, name: cutName(user.name) }, ...data }, WEBHOOK_TIMEOUT_MS);
    if (!result.ok) console.error(`[madauth] Webhook "${type}" for ${to} failed: ${result.reason}`);
    return result.ok;
  };

  const sendLimited = async (user: StoredUser, type: WebhookType, data: Record<string, unknown>, to?: string): Promise<boolean> => {
    if (Date.now() - user.lastMailAt < MAIL_INTERVAL_MS) return true;
    if (!(await deliver(user, type, data, to))) return false;
    // Only now: after a failure the user can try again right away.
    await users.updateUser(user.id, { lastMailAt: Date.now() });
    return true;
  };

  return {
    sendEmail: (user, type, data) => sendLimited(user, type, data),

    async sendLinkEmail(user, purpose, target, locale, newEmail) {
      if (Date.now() - user.lastMailAt < MAIL_INTERVAL_MS) return true;
      const { ttl, param, type } = LINKS[purpose];
      const { token, code } = await users.issueVerification(user.id, purpose, ttl, newEmail ?? null);
      const link = new URL(target);
      link.hash = `${param}=${token}`;
      return sendLimited(user, type, { link: link.href, code, expiresAt: Date.now() + ttl, site: target.host, locale }, newEmail);
    },

    async sendChangedNotice(user, previousEmail, target, locale) {
      if (!webhook.wants('email.send_email_changed')) return true;
      return deliver(user, 'email.send_email_changed', { link: target.href, site: target.host, locale }, previousEmail);
    },

    async sendAccountEmail(user, type, target, locale) {
      if (!webhook.wants(type)) return true;
      const now = await ctx.methods();
      const methods = await users.signInMethods(user.id, signInPredicate(now.configured, now.settings));
      return sendLimited(user, type, { link: target.href, site: target.host, locale, methods });
    },

    async sendNoAccountEmail(email, user, target, locale) {
      const type = 'email.send_no_account';
      if (!webhook.wants(type)) return true;
      // Without `user`, also for a sign-up nobody finished: its name may be someone else's words, and the
      // call is the same for every address nobody signs in with.
      const send = async (to: string): Promise<boolean> => {
        const result = await webhook.call(type, { to, link: target.href, site: target.host, locale }, WEBHOOK_TIMEOUT_MS);
        if (!result.ok) console.error(`[madauth] Webhook "${type}" for ${to} failed: ${result.reason}`);
        return result.ok;
      };
      if (user) {
        if (Date.now() - user.lastMailAt < MAIL_INTERVAL_MS) return true;
        if (!(await send(user.email))) return false;
        await users.updateUser(user.id, { lastMailAt: Date.now() });
        return true;
      }
      const emailNormalized = normalizeEmail(email);
      if (!(await users.claimNoAccountMail(emailNormalized, MAIL_INTERVAL_MS))) return true;
      if (await send(email)) return true;
      // After a failure the address can be asked for again right away.
      await users.releaseNoAccountMail(emailNormalized);
      return false;
    },

    async consume(data, purpose) {
      if (typeof data.token === 'string' && data.token) {
        return { userId: await users.consumeLinkToken(data.token, purpose), via: 'link' };
      }
      if (isValidEmail(data.email) && typeof data.code === 'string') {
        const user = await users.findByEmail(normalizeEmail(data.email));
        if (!user) return { userId: null, via: 'code' };
        return { ...(await users.consumeCode(user, purpose, data.code.replace(/\s/g, ''))), via: 'code' };
      }
      return { userId: null, via: 'code' };
    },

    invalidVerification(c, { via, locked }) {
      if (locked) {
        return error(c, 429, 'codes_locked', 'Too many wrong codes. Use the link in an e-mail, or ask for a new e-mail later: the codes work again after a while.');
      }
      return via === 'link'
        ? error(c, 400, 'link_invalid', 'The link is invalid, expired or was already used.')
        : error(c, 400, 'code_invalid', 'The code is wrong or expired.');
    },
  };
}

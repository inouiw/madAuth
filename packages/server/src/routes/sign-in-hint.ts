// The sign-in hint: someone who can't sign in asks how their address signs in, and the answer goes to the
// address, never to the page. See "The sign-in hint" in docs/sign-in-methods.md.
import type { Hono } from 'hono';
import type { AppContext } from '../app.js';
import { isValidEmail, normalizeEmail } from '../password.js';
import type { Users } from '../users.js';
import { localeOf, type WebhookClient } from '../webhooks.js';
import { createEmails } from './emails.js';
import { accepted, body, error, redirectTarget, unavailable } from './helpers.js';

export function signInHintRoutes(app: Hono, ctx: AppContext, users: Users, webhook: WebhookClient): void {
  const emails = createEmails(ctx, users, webhook);

  /**
   * `{ email, redirectTo, locale? }` → 202, the same for every address. The owner of an address that signs in
   * gets `email.send_sign_in_hint` with their methods. An address nobody signs in with (unknown, or held by a
   * sign-up nobody finished) gets `email.send_no_account`, if the receiver takes that type. One e-mail a minute
   * per address either way; within that minute nothing is sent, and the answer is the same.
   */
  app.post('/auth/email/sign-in-hint', async (c) => {
    const data = await body(c);
    const target = redirectTarget(ctx, c, data.redirectTo);
    if (target instanceof Response) return target;
    if (!isValidEmail(data.email)) return error(c, 400, 'invalid_email', 'This is not a valid e-mail address.');
    const email = data.email.trim();
    const locale = localeOf(data.locale);

    const user = await users.findByEmail(normalizeEmail(email));
    const signsIn = !!user?.emailVerified && (await users.hasSignInMethod(user.id));
    const sent = signsIn
      ? await emails.sendAccountEmail(user, 'email.send_sign_in_hint', target, locale)
      : await emails.sendNoAccountEmail(email, user, target, locale);
    return sent ? accepted(c) : unavailable(c);
  });
}

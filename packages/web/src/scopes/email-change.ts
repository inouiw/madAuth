import { fail, ok, type Result } from '../result.js';
import { serverCalls, type Core } from './core.js';
import { currentPage, type SendEmailOptions } from './email.js';

/**
 * The signed-in user's e-mail address: changing it. Needs no provider; the server offers it when its webhook sends
 * `email.send_email_change`. `Madauth.showManageSignInMethodsDialog()` shows it as the address's row with "Change".
 */
export interface EmailApi {
  /**
   * Sends a link and a 6-digit code to the new address; nothing changes until one of them is used. Only within two
   * minutes of signing in, else it fails with `reauth_required`. The answer is the same when another account has
   * the address (its owner is told instead), so nobody learns here which addresses have an account. Fails with
   * `invalid_email`, `same_email` (it is the user's address already), `too_soon` (an e-mail went to the user less
   * than a minute ago), `no_session`, `flow_not_enabled` (the server doesn't offer it) or `temporarily_unavailable`.
   */
  change(options: SendEmailOptions): Promise<Result>;
  /**
   * Makes the change with the code from the e-mail, at the browser where the user asked for it. The link in the
   * e-mail is handled by `Madauth.initialize` when the page opens from it (`emailChanged` in its result). The former
   * address is told. Fails with `code_invalid`, `codes_locked`, `email_taken` (another account took the address
   * meanwhile), `no_session` or `flow_not_enabled`.
   */
  confirmChange(options: { code: string }): Promise<Result<{ email: string }>>;
  /** Whether the server lets users change their address; false until initialized. */
  readonly changeable: boolean;
}

export function createEmailApi(core: Core): EmailApi {
  const off = () => fail('flow_not_enabled', 'The madAuth server does not let users change their address: its WEBHOOK_EVENTS lacks email.send_email_change.');
  const call = serverCalls(core, { isOn: (config) => !!config?.email.change, switchedOff: off });

  return {
    async change({ email, redirectTo }) {
      const result = await call('/auth/email/change', { body: { email, redirectTo: redirectTo ?? currentPage(), locale: core.locale() }, session: true });
      return result.isSuccess ? ok() : result;
    },

    async confirmChange({ code }) {
      const result = await call<{ email: string }>('/auth/email/change/confirm', { body: { code, redirectTo: currentPage(), locale: core.locale() }, session: true });
      if (!result.isSuccess) return result;
      const user = core.currentUser();
      if (user) core.signedIn({ ...user, email: result.email });
      return ok({ email: result.email });
    },

    get changeable() {
      return !!core.config()?.email.change;
    },
  };
}

import { fail, ok, type Result } from '../result.js';
import { serverCalls, type Core } from './core.js';
import { currentPage, type SendEmailOptions } from './email.js';

/**
 * The signed-in user's e-mail address: changing it. Needs no provider; the server offers it when its webhook sends
 * `email.send_email_change`. `Madauth.showManageSignInMethodsDialog()` shows it as the address's row with "Change".
 * And, for someone who can't sign in, the sign-in hint: an e-mail that says how their address signs in.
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
  /**
   * Sends the address an e-mail that says how it signs in (e.g. with a passkey), for someone who can't sign in and
   * doesn't know which address or method they used. It succeeds for every address, so the page learns nothing:
   * tell the user to check their inbox. An address without an account is told so by e-mail when `signInHint` is
   * `all`, and gets nothing when it is `accounts`. One e-mail a minute per address. Fails with `invalid_email`,
   * `flow_not_enabled` (the server doesn't offer it) or `temporarily_unavailable`.
   */
  sendSignInHint(options: SendEmailOptions): Promise<Result>;
  /**
   * Whether the server sends sign-in hints, and to whom: `all` (an address without an account is told so too),
   * `accounts` (only an address with an account gets an e-mail), or false; false until initialized.
   */
  readonly signInHint: 'accounts' | 'all' | false;
}

export function createEmailApi(core: Core): EmailApi {
  const off = () => fail('flow_not_enabled', 'The madAuth server does not let users change their address: its WEBHOOK_EVENTS lacks email.send_email_change.');
  const call = serverCalls(core, { isOn: (config) => !!config?.email.change, switchedOff: off });

  const hint = serverCalls(core, {
    isOn: (config) => !!config?.email.signInHint,
    switchedOff: () => fail('flow_not_enabled', 'The madAuth server does not send sign-in hints: its WEBHOOK_EVENTS lacks email.send_sign_in_hint.'),
  });

  return {
    async sendSignInHint({ email, redirectTo }) {
      const result = await hint('/auth/email/sign-in-hint', { body: { email, redirectTo: redirectTo ?? currentPage(), locale: core.locale() } });
      return result.isSuccess ? ok() : result;
    },

    get signInHint() {
      return core.config()?.email.signInHint ?? false;
    },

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

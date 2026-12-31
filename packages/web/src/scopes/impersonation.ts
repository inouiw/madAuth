import { ok, type MadauthUser, type Result } from '../result.js';
import { serverCalls, type Core } from './core.js';

/** Whom to act as, by `email` or `userId`, and why (at most 200 characters): the user reads the reason in their e-mail. */
export type ImpersonateOptions = ({ email: string } | { userId: string }) & { reason?: string };

/**
 * Acting as another user, for users with the role `impersonate` (the role `admin` alone does not do), e.g. to see the
 * app as a user who reports a problem. `Madauth.currentUser` is the user then, with `actor`, and so is the session your
 * backends see. madAuth refuses every change to the account meanwhile (`not_while_impersonating`). See
 * "Impersonation" in docs/server.md.
 */
export interface ImpersonationApi {
  /**
   * Starts acting as a user at this browser, for 30 minutes by default. `notified` says whether the user was told by
   * e-mail: false when the server's webhook doesn't take `email.send_impersonated`. Only within two minutes of
   * signing in, else it fails with `reauth_required`. Fails with `forbidden` (without the role), `user_not_found`,
   * `invalid_email`, `user_not_impersonable` (an admin, another user with the role, or an address that isn't
   * confirmed), `invalid_options` (the reason is too long), `temporarily_unavailable` (the e-mail can't be sent) or
   * `no_session`.
   */
  start(options: ImpersonateOptions): Promise<Result<{ user: MadauthUser; notified: boolean }>>;
  /**
   * Goes back to the own session; `user` is whoever that is. The same when the impersonation has ended meanwhile.
   * Fails with `no_session` when the own session has ended too.
   */
  end(): Promise<Result<{ user: MadauthUser }>>;
}

export function createImpersonationApi(core: Core, on: { signedOut(): void; /** The browser's session changed, for the other tabs too. */ changed(): void }): ImpersonationApi {
  const call = serverCalls(core);
  return {
    async start(options) {
      const result = await call<{ user: MadauthUser; notified: boolean }>('/auth/impersonation/start', { body: { ...options, locale: core.locale() }, session: true });
      if (!result.isSuccess) return result;
      core.signedIn(result.user);
      on.changed();
      return ok({ user: result.user, notified: result.notified });
    },
    async end() {
      const result = await call<{ user: MadauthUser }>('/auth/impersonation/end', { session: true });
      if (result.isSuccess) core.signedIn(result.user);
      else if (result.error.code === 'no_session') on.signedOut();
      if (result.isSuccess || result.error.code === 'no_session') on.changed();
      return result.isSuccess ? ok({ user: result.user }) : result;
    },
  };
}

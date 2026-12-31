import { startRedirect } from '../providers/redirect.js';
import { ok, type Result } from '../result.js';
import { serverCalls, type Core } from './core.js';

/** The company sign-in of an address, as `Madauth.sso.signIn` finds it. */
export interface SsoConnection {
  /** Its id, which is its method's in `user.amr`. */
  id: string;
  name: string;
}

/**
 * Enterprise connections for custom login screens: a company's own identity provider signs in the addresses of the
 * company's domains. A screen asks for the address first and passes it to {@link signIn}. See "Enterprise
 * connections" in docs/server.md.
 */
export interface SsoApi {
  /** Whether the server has a connection that is on, so the screen should ask for the address first; false until initialized. */
  readonly available: boolean;
  /**
   * Finds the connection for the address's domain. With one, the browser goes to the company's sign-in and comes back
   * to this page, whose `Madauth.initialize` reports the result. Without, `connection` is null and nothing else
   * happens: go on with the other methods. It says nothing about whether the address has an account. Fails with
   * `invalid_email`.
   */
  signIn(options: { email: string }): Promise<Result<{ connection: SsoConnection | null }>>;
}

export function createSsoApi(core: Core): SsoApi {
  const call = serverCalls(core);
  const available = () => !!core.config()?.sso;
  return {
    get available() {
      return available();
    },
    async signIn({ email }) {
      const ready = await core.whenReady();
      if (!ready.isSuccess) return ready;
      if (!available()) return ok({ connection: null });
      const found = await call<{ connection: SsoConnection | null }>('/auth/sso/find', { body: { email } });
      if (!found.isSuccess) return found;
      if (found.connection) startRedirect({ serverUrl: core.serverUrl()!, locale: core.locale() }, found.connection.id);
      return ok({ connection: found.connection });
    },
  };
}

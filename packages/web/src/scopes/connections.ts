import { ok, type Result } from '../result.js';
import { serverCalls, type Core } from './core.js';

/** A scope a chat app asks for, with what it allows in words: the app's own description, or madAuth's for `openid`, `offline_access`, `profile` and `email`. */
export interface ConsentScope {
  name: string;
  description: string;
}

/** What a chat app asks for, as `Madauth.consent.lookup` finds it for the app's consent page. */
export interface ConsentRequest {
  /** The id of the authorization that waits (`az_…`), from the page's URL (`madauth_consent`). */
  id: string;
  /**
   * The chat app: its client ID (the URL of its metadata document), its name and logo as that document names them,
   * and its host, e.g. `claude.ai`, which the page shows next to the name.
   */
  client: { id: string; name: string; host: string; logoUri: string | null };
  /** Where the browser goes back to after the answer, e.g. `https://claude.ai/api/mcp/auth_callback`. */
  redirectUri: string;
  scopes: ConsentScope[];
  /** When the request stops waiting (milliseconds since 1970): ten minutes after it came. */
  expiresAt: number;
}

/**
 * The app's consent page for chat apps (Claude, ChatGPT and other third-party clients of madAuth's OpenID Connect
 * provider; see "Chat apps and other third-party clients" in docs/server.md): madAuth sends the browser there with
 * `madauth_consent=<id>` when a chat app asks for access the user hasn't given it yet.
 */
export interface ConsentApi {
  /**
   * What the chat app asks for. Only the user who was signed in when it asked can read and answer it. Fails with
   * `no_session` or `consent_not_found` (unknown, expired after ten minutes, or answered already).
   */
  lookup(id: string): Promise<Result<ConsentRequest>>;
  /**
   * Allows it: madAuth keeps the consent and answers where the browser goes next, `location.assign(redirectTo)`,
   * which ends at the chat app with its code. Fails with `no_session`, `consent_not_found` or `reauth_required` (the
   * sign-in is too old: sign in again and allow again).
   */
  approve(id: string): Promise<Result<{ redirectTo: string }>>;
  /** Cancels it: the chat app gets `access_denied` at `redirectTo`. Fails with `no_session` or `consent_not_found`. */
  deny(id: string): Promise<Result<{ redirectTo: string }>>;
}

/** A chat app the user connected, as `Madauth.connections.list` answers it. */
export interface ConnectionInfo {
  /** Its id (`con_…`), which {@link ConnectionsApi.revoke} takes. */
  id: string;
  /** The chat app's client ID, the URL of its metadata document. */
  clientId: string;
  /** Its name, as its metadata document named it when the user consented. */
  name: string;
  /** The host of its client ID, e.g. `chatgpt.com`. */
  host: string;
  /** Every scope the user gave it. */
  scopes: string[];
  /** When the user connected it (milliseconds since 1970). */
  createdAt: number;
  /** When it last got tokens, to the hour. */
  lastUsedAt: number;
}

/**
 * The chat apps the signed-in user connected, and disconnecting one. Connections are no API keys: they don't count
 * against the keys and aren't in their list. A password reset or change, resetting the user's sign-in, ending their
 * other sessions and deleting the account end them all.
 */
export interface ConnectionsApi {
  /** The user's connections, oldest first. Fails with `no_session`. */
  list(): Promise<Result<{ connections: ConnectionInfo[] }>>;
  /**
   * Disconnects a chat app: its refresh tokens and the consent end, so it asks the user again next time. Its last
   * access token works until it expires, at most 15 minutes. Takes no recent sign-in. Fails with
   * `connection_not_found` or `no_session`.
   */
  revoke(id: string): Promise<Result>;
}

export function createConsentApi(core: Core): ConsentApi {
  const call = serverCalls(core);
  return {
    async lookup(id) {
      const result = await call<ConsentRequest>('/auth/consent/lookup', { body: { id }, session: true });
      return result.isSuccess ? ok({ id: result.id, client: result.client, redirectUri: result.redirectUri, scopes: result.scopes, expiresAt: result.expiresAt }) : result;
    },
    async approve(id) {
      const result = await call<{ redirectTo: string }>('/auth/consent/approve', { body: { id }, session: true });
      return result.isSuccess ? ok({ redirectTo: result.redirectTo }) : result;
    },
    async deny(id) {
      const result = await call<{ redirectTo: string }>('/auth/consent/deny', { body: { id }, session: true });
      return result.isSuccess ? ok({ redirectTo: result.redirectTo }) : result;
    },
  };
}

export function createConnectionsApi(core: Core): ConnectionsApi {
  const call = serverCalls(core);
  return {
    async list() {
      const result = await call<{ connections: ConnectionInfo[] }>('/auth/connections', { method: 'GET', session: true });
      return result.isSuccess ? ok({ connections: result.connections }) : result;
    },
    async revoke(id) {
      const result = await call('/auth/connections/revoke', { body: { id }, session: true });
      return result.isSuccess ? ok() : result;
    },
  };
}

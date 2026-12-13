// A user's connections to third-party clients (chat apps, see third-party-clients.ts): the consent they gave a client,
// which its refresh tokens go with, and the authorizations that wait for the user's consent on the app's page.
// See "Chat apps and other third-party clients" in docs/server.md.
import { createHash, randomBytes } from 'node:crypto';
import type { Row, StoreAdapter } from './store/schema.js';

/** How long an authorization waits for the user's consent. */
export const PENDING_AUTHORIZATION_TTL_MS = 10 * 60 * 1000;

/** How often the time of a connection's last use is written at most: "last used" is shown as a date. */
const LAST_USED_PRECISION_MS = 60 * 60 * 1000;

/**
 * What a user consented to give a client, see `oidcConsent` in the schema. Its session version is the user's when
 * they consented: a password reset or change, a sign-in reset and ending the other sessions end it, as they end the
 * client's refresh tokens.
 */
export interface StoredConsent {
  /** `con_…`, the same for the same user and client: one record per connection. */
  id: string;
  userId: string;
  /** The client ID, the URL of its metadata document. */
  clientId: string;
  /** The client's name, as its metadata document named it when the user consented. */
  name: string;
  /** Every scope the user consented to, separated by spaces. */
  scope: string;
  sessionVersion: number;
  createdAt: number;
  updatedAt: number;
  /** When the client last got tokens with it, to the hour. */
  lastUsedAt: number;
}

/** A connection as its user sees it. */
export interface ConnectionInfo {
  id: string;
  clientId: string;
  name: string;
  /** The host of the client ID, e.g. `claude.ai`. */
  host: string;
  scopes: string[];
  createdAt: number;
  lastUsedAt: number;
}

export const connectionInfo = (consent: StoredConsent): ConnectionInfo => ({
  id: consent.id,
  clientId: consent.clientId,
  name: consent.name,
  host: new URL(consent.clientId).hostname,
  scopes: consent.scope.split(' ').filter(Boolean),
  createdAt: consent.createdAt,
  lastUsedAt: consent.lastUsedAt,
});

/** An authorization request of a third-party client that waits for the user's consent, see `oidcAuthorization` in the schema. */
export interface StoredPendingAuthorization {
  /** `az_…`, which the consent page gets. */
  id: string;
  /** The user who was signed in: only they decide it. */
  userId: string;
  clientId: string;
  /** The client's name and logo, from its metadata document. */
  clientName: string;
  logoUri: string | null;
  /** The authorization request's parameters as JSON, to send the browser back to once the user consented. */
  params: string;
  /** The scopes asked for, separated by spaces. */
  scope: string;
  expiresAt: number;
}

const consentId = (userId: string, clientId: string): string => `con_${createHash('sha256').update(`${userId} ${clientId}`).digest('base64url').slice(0, 32)}`;

const scopesOf = (scope: string): string[] => scope.split(' ').filter(Boolean);

/** How often an instance at most deletes the expired authorizations of every user. */
const CLEANUP_INTERVAL_MS = 60 * 60 * 1000;

export class Connections {
  private cleanedAt = 0;

  constructor(private readonly store: StoreAdapter) {}

  /** The user's consent for a client, if it still counts (from their session version of now). */
  async consent(userId: string, clientId: string, sessionVersion: number): Promise<StoredConsent | null> {
    const consent = (await this.store.findOne('oidcConsent', { id: consentId(userId, clientId) })) as StoredConsent | null;
    return consent && consent.userId === userId && consent.sessionVersion === sessionVersion ? consent : null;
  }

  /** Whether the user consented to give the client all of `scopes`. */
  async covers(userId: string, clientId: string, sessionVersion: number, scopes: readonly string[]): Promise<boolean> {
    const consent = await this.consent(userId, clientId, sessionVersion);
    return !!consent && scopes.every((scope) => scopesOf(consent.scope).includes(scope));
  }

  /**
   * Records the user's consent for a client and these scopes, together with those they consented to before (with
   * the same session version): a client that asks for some of them again isn't asked for again. Null if the consent
   * kept changing meanwhile (other answers at the same time), so the user tries again.
   */
  async grant(userId: string, clientId: string, name: string, scopes: readonly string[], sessionVersion: number): Promise<StoredConsent | null> {
    const id = consentId(userId, clientId);
    const now = Date.now();
    for (let attempt = 0; attempt < 3; attempt++) {
      const current = await this.consent(userId, clientId, sessionVersion);
      if (current) {
        const scope = [...new Set([...scopesOf(current.scope), ...scopes])].join(' ');
        const patch = { name, scope, updatedAt: now };
        if ((await this.store.update('oidcConsent', { id, scope: current.scope, sessionVersion }, patch)) === 1) return { ...current, ...patch };
        continue;
      }
      // An ended one (an older session version) makes way for the new one.
      await this.store.delete('oidcConsent', { id });
      const consent: StoredConsent = { id, userId, clientId, name, scope: [...new Set(scopes)].join(' '), sessionVersion, createdAt: now, updatedAt: now, lastUsedAt: now };
      if (await this.store.create('oidcConsent', consent as unknown as Row)) return consent;
    }
    return null;
  }

  /** The user's connections that still count, oldest first. Those that ended (an older session version) go. */
  async list(userId: string, sessionVersion: number): Promise<StoredConsent[]> {
    const all = (await this.store.findMany('oidcConsent', { userId })) as unknown as StoredConsent[];
    const ended = all.filter((consent) => consent.sessionVersion !== sessionVersion);
    await Promise.all(ended.map((consent) => this.store.delete('oidcConsent', { id: consent.id })));
    return all.filter((consent) => consent.sessionVersion === sessionVersion).sort((a, b) => a.createdAt - b.createdAt);
  }

  /**
   * Ends a connection of the user: its consent, its refresh tokens and its unused codes. Resolves to it, or null if
   * the user has no such connection (any more). Its last access token works until it expires, at most 15 minutes.
   */
  async revoke(userId: string, id: string): Promise<StoredConsent | null> {
    const consent = (await this.store.findOne('oidcConsent', { id, userId })) as StoredConsent | null;
    if (!consent || (await this.store.delete('oidcConsent', { id, userId })) !== 1) return null;
    await this.store.delete('oidcRefreshToken', { userId, clientId: consent.clientId });
    await this.store.delete('oidcCode', { userId, clientId: consent.clientId });
    return consent;
  }

  /**
   * Whether the user is still connected to the client: checked after the client got a refresh token, so one that a
   * disconnect at the same time missed goes now with the client's other tokens. Notes the use, at most once an hour.
   */
  async connected(userId: string, clientId: string, sessionVersion: number): Promise<boolean> {
    const consent = await this.consent(userId, clientId, sessionVersion);
    if (!consent) {
      await this.store.delete('oidcRefreshToken', { userId, clientId });
      return false;
    }
    const now = Date.now();
    if (now - consent.lastUsedAt >= LAST_USED_PRECISION_MS) await this.store.update('oidcConsent', { id: consent.id }, { lastUsedAt: now });
    return true;
  }

  // --- Authorizations that wait for the user's consent ---

  /**
   * Keeps an authorization request until the user decides on the consent page. Removes the user's expired ones first,
   * and those of every user at most once an hour (with a store that can; DynamoDB's TTL deletes them by itself).
   */
  async startPending(pending: Omit<StoredPendingAuthorization, 'id' | 'expiresAt'>): Promise<StoredPendingAuthorization> {
    const now = Date.now();
    const stale = (await this.store.findMany('oidcAuthorization', { userId: pending.userId })) as unknown as StoredPendingAuthorization[];
    await Promise.all(stale.filter((p) => p.expiresAt <= now).map((p) => this.store.delete('oidcAuthorization', { id: p.id })));
    if (this.store.deleteExpired && now - this.cleanedAt >= CLEANUP_INTERVAL_MS) {
      this.cleanedAt = now;
      await this.store.deleteExpired('oidcAuthorization', now).catch((e: unknown) => {
        console.error(`[madauth] Could not delete the expired authorizations, tried again in an hour: ${(e as Error).message}`);
      });
    }
    const record: StoredPendingAuthorization = { id: `az_${randomBytes(24).toString('base64url')}`, ...pending, expiresAt: now + PENDING_AUTHORIZATION_TTL_MS };
    await this.store.create('oidcAuthorization', record as unknown as Row);
    return record;
  }

  /** The user's waiting authorization with this id, if it hasn't expired. */
  async findPending(id: unknown, userId: string): Promise<StoredPendingAuthorization | null> {
    if (typeof id !== 'string' || !id.startsWith('az_')) return null;
    const record = (await this.store.findOne('oidcAuthorization', { id })) as StoredPendingAuthorization | null;
    return record && record.userId === userId && record.expiresAt > Date.now() ? record : null;
  }

  /** Takes the user's waiting authorization, so it is decided once. Null if it is not theirs, expired, or decided already. */
  async takePending(id: unknown, userId: string): Promise<StoredPendingAuthorization | null> {
    const record = await this.findPending(id, userId);
    if (!record || (await this.store.delete('oidcAuthorization', { id: record.id, userId })) !== 1) return null;
    return record;
  }
}

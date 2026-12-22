/** A value of a record field. */
export type Value = string | number | boolean | null;

/** A record: field name → value. Field names are the camelCase names from {@link madauthSchema}. */
export type Row = Record<string, Value>;

/** Filter: every field must equal the given value (`null` matches empty fields). */
export type Where = Record<string, Value>;

/**
 * Stores madAuth's records in a database. madAuth does all the security work (hashing, throttling,
 * single-use links); an adapter only stores the models of {@link madauthSchema}.
 *
 * Check an implementation with `storeAdapterContract` from `@madauth/server/testing`.
 */
export interface StoreAdapter {
  /** Inserts a record. Resolves to false and writes nothing if a `unique` or primary-key value already exists. */
  create(model: string, data: Row): Promise<boolean>;
  findOne(model: string, where: Where): Promise<Row | null>;
  findMany(model: string, where: Where, opts?: { limit?: number }): Promise<Row[]>;
  /**
   * Changes the given fields of the matching records. Resolves to the number of records changed. A `unique`
   * field may change too (a user's address, since version 19): a record whose new value another record has
   * already is left as it was and not counted. Primary keys and indexed fields never change.
   */
  update(model: string, where: Where, patch: Row): Promise<number>;
  /**
   * Deletes the matching records. Resolves to the number of records deleted; madAuth relies on this count
   * to use a link or code only once, so it must be exact when two requests delete the same record.
   */
  delete(model: string, where: Where): Promise<number>;
  /**
   * The records of a model, a page at a time: at most `limit`, in an order the adapter chooses that stays the
   * same, starting after the record whose id is `after` (which may be gone by now), or at the first one.
   * Fewer than `limit` means there are no more. A record that exists for the whole scan is returned once;
   * one added or deleted meanwhile may be or not. madAuth scans only for admins, e.g. to search users.
   */
  scan(model: string, opts: { after?: string; limit: number }): Promise<Row[]>;
  /**
   * Optional: deletes the records of a model whose `expiry` field (see {@link FieldDef}) is at or before `now`, and
   * resolves to how many. madAuth calls it now and then for the models that have such a field (the sessions, the authorizations that wait for consent), so
   * the records of users who never come back go too. A store that deletes them by itself (DynamoDB's TTL) or
   * leaves them doesn't need it: madAuth never reads an expired record as valid.
   */
  deleteExpired?(model: string, now: number): Promise<number>;
}

export type FieldType = 'string' | 'number' | 'boolean';

export interface FieldDef {
  type: FieldType;
  primaryKey?: boolean;
  unique?: boolean;
  /** Looked up often, so it should have an index. */
  index?: boolean;
  nullable?: boolean;
  /**
   * When the record is of no use any more (milliseconds since 1970): a store may delete it from then on, e.g. with
   * DynamoDB's TTL or {@link StoreAdapter.deleteExpired}. madAuth itself treats such a record as gone. At most one per model.
   */
  expiry?: boolean;
}

/** The field of a model that says when its records expire (see {@link FieldDef.expiry}), or undefined. */
export function expiryField(fields: Record<string, FieldDef>): string | undefined {
  return Object.keys(fields).find((field) => fields[field].expiry);
}

export interface Schema {
  /** Increases with every change to the models. */
  version: number;
  models: Record<string, { fields: Record<string, FieldDef> }>;
}

/** The records madAuth stores. Timestamps are milliseconds since 1970. */
export const madauthSchema = {
  version: 19,
  models: {
    /** Someone who signed in, whichever way: the e-mail address is the identity shared by the sign-in methods. */
    user: {
      fields: {
        id: { type: 'string', primaryKey: true },
        email: { type: 'string' },
        emailNormalized: { type: 'string', unique: true },
        emailVerified: { type: 'boolean' },
        name: { type: 'string', nullable: true },
        sessionVersion: { type: 'number' },
        /** When the last e-mail was sent to the user: at most one per minute. */
        lastMailAt: { type: 'number' },
        /** When the last SMS was sent to the user: at most one per minute, counted apart from the e-mails (since version 6). */
        lastSmsAt: { type: 'number', nullable: true },
        /** Wrong e-mail codes in a row, counted across e-mails (since version 2). */
        wrongCodes: { type: 'number' },
        /**
         * When the lock that 10 wrong e-mail codes in a row put on the user's codes lifts, and how many such locks
         * there were since a link or a right code was last used: each lasts twice as long as the one before, from
         * an hour up to a day. Empty in records from before version 17, and for a user never locked (since version 17).
         */
        codesLockedUntil: { type: 'number', nullable: true },
        codeLocks: { type: 'number', nullable: true },
        /** What admins attached to the user, as JSON, e.g. `{"roles":["admin"]}` (since version 4). */
        claims: { type: 'string', nullable: true },
        /**
         * When the user's first session started: the sign-up was complete, with every second factor the
         * policy asked for. 0 until then. Empty in records from before version 7, whose sign-up counts as
         * complete (since version 7).
         */
        signedUpAt: { type: 'number', nullable: true },
        /**
         * The method the user's pending sign-up confirms the address for: `password`, `authenticator` (the
         * authenticator app; `totp`, its id before 0.6, is read as `authenticator`) or `passkey`. Set by each
         * sign-up that sends a confirmation e-mail; the latest one wins. Empty in records from before version
         * 9 (since version 9).
         */
        signUpMethod: { type: 'string', nullable: true },
        /**
         * The second factor the user wants to be asked for first: `passkey`, `authenticator` or `sms`. Empty for
         * the usual order, and in records from before version 11 (since version 11).
         */
        preferredSecondFactor: { type: 'string', nullable: true },
        /**
         * Wrong device codes (the device authorization grant) the user typed since `wrongDeviceCodeAt`: after five
         * within ten minutes, the lookup waits. Empty in records from before version 13 (since version 13).
         */
        wrongDeviceCodes: { type: 'number', nullable: true },
        wrongDeviceCodeAt: { type: 'number', nullable: true },
        createdAt: { type: 'number' },
      },
    },
    /**
     * How a user signs in. `key` is `password:<userId>`, `google:<sub>`, `totp:<userId>` (the authenticator
     * app, whose `secret` is encrypted), `email-link:<userId>`, `sms:<userId>` (the phone that gets the
     * codes of the second factor) or `passkey:<hash of the credential id>` (one per passkey; `secret` is its
     * public key).
     */
    account: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        key: { type: 'string', unique: true },
        secret: { type: 'string', nullable: true },
        failedAttempts: { type: 'number' },
        lockedUntil: { type: 'number' },
        /** The address the provider reported at the last sign-in, e.g. Google's current primary address (since version 4). */
        email: { type: 'string', nullable: true },
        /** The time step of the last authenticator code that was accepted, so a code works once; 0 before (since version 5). */
        lastUsedStep: { type: 'number' },
        /**
         * The setup an authenticator secret came from; its recovery codes carry the same id, so the app and
         * its codes always belong together. Empty for other accounts (since version 5).
         */
        setupId: { type: 'string', nullable: true },
        /** The phone number of an `sms:` account, in E.164 form (`+41791234567`). Empty for other accounts (since version 6). */
        phone: { type: 'string', nullable: true },
        /**
         * The user's id when the account is how they sign in (their one primary method), empty for a second
         * factor. Unique, so a user has one primary method at most (since version 7; empty in older records).
         */
        primaryUserId: { type: 'string', nullable: true, unique: true },
        /**
         * Whether the account is a second factor (an authenticator app that is a step of the user's sign-in
         * method, or a phone for SMS codes) rather than a sign-in method. Empty in records from before version 7,
         * which madAuth tells apart by their key (since version 7).
         */
        secondFactor: { type: 'boolean', nullable: true },
        /** A passkey's name, which the user can change. Empty for other accounts (since version 8). */
        name: { type: 'string', nullable: true },
        /** A passkey's credential id (base64url), which the browser asks the authenticator for. Empty for other accounts (since version 8). */
        credentialId: { type: 'string', nullable: true },
        /** A passkey's signature counter at its last use; 0 for passkeys that keep none (since version 8). */
        signCount: { type: 'number', nullable: true },
        /** How the browser reaches a passkey's authenticator (`internal,hybrid`), as it reported them (since version 8). */
        transports: { type: 'string', nullable: true },
        /** When a passkey last signed in, or 0 (since version 8). */
        lastUsedAt: { type: 'number', nullable: true },
        /** The domain a passkey belongs to (the WebAuthn relying party id); it answers only there (since version 8). */
        rpId: { type: 'string', nullable: true },
        createdAt: { type: 'number' },
      },
    },
    /**
     * A recovery code of a user's authenticator app (since version 5). `id` is the code's keyed hash; the
     * record goes when the code is used. It works only while the account's `setupId` is its own.
     */
    recoveryCode: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        setupId: { type: 'string' },
        createdAt: { type: 'number' },
      },
    },
    /** A pending e-mail verification, password reset, sign-in link, address change or SMS code. `id` is the SHA-256 of the link token. */
    verification: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        purpose: { type: 'string' },
        codeHash: { type: 'string' },
        attempts: { type: 'number' },
        expiresAt: { type: 'number' },
        /** The new address of an address change (purpose `change`), as the user typed it; empty for the other purposes (since version 19). */
        email: { type: 'string', nullable: true },
      },
    },
    /**
     * An API key of a user (since version 10): what programs that call an API on the user's behalf send. The
     * key itself is never stored: `hash` is its SHA-256, by which madAuth finds it.
     */
    apiKey: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        hash: { type: 'string', unique: true },
        name: { type: 'string' },
        /** Its scopes, separated by spaces, e.g. `madauth:claims:read orders:read`. */
        scopes: { type: 'string' },
        createdAt: { type: 'number' },
        /** When it stops working; empty: never. */
        expiresAt: { type: 'number', nullable: true },
        /** When it was last used, to the hour; 0: never. */
        lastUsedAt: { type: 'number' },
      },
    },
    /**
     * An application that signs its users in with madAuth as its OpenID Connect provider (since version 12),
     * registered by an admin. `id` is its client ID; its secret is never stored, only its SHA-256.
     */
    oidcClient: {
      fields: {
        id: { type: 'string', primaryKey: true },
        name: { type: 'string' },
        /** The SHA-256 of its secret; empty for a public client (a native or browser app), which has none. */
        secretHash: { type: 'string', nullable: true },
        /** Where it may be sent back to after the sign-in, as a JSON list. */
        redirectUris: { type: 'string' },
        /** Where it may be sent back to after signing the user out, as a JSON list. */
        postLogoutRedirectUris: { type: 'string' },
        createdAt: { type: 'number' },
        updatedAt: { type: 'number' },
        /** The address of the admin who changed it last. */
        updatedBy: { type: 'string', nullable: true },
        /** Whether it may use the device authorization grant (RFC 8628). Empty in records from before version 13: no (since version 13). */
        deviceFlow: { type: 'boolean', nullable: true },
        /** Whether it may exchange a Google ID token for tokens (RFC 8693). Empty in records from before version 14: no (since version 14). */
        tokenExchange: { type: 'boolean', nullable: true },
        /** The algorithm of its ID tokens, `ES256` or `RS256`. Empty in records from before version 15: ES256 (since version 15). */
        idTokenAlg: { type: 'string', nullable: true },
      },
    },
    /**
     * An authorization code that a client exchanges for its tokens (since version 12). `id` is the code's
     * SHA-256; the record goes when the code is used.
     */
    oidcCode: {
      fields: {
        id: { type: 'string', primaryKey: true },
        clientId: { type: 'string' },
        userId: { type: 'string', index: true },
        redirectUri: { type: 'string' },
        /** The scopes granted, separated by spaces. */
        scope: { type: 'string' },
        nonce: { type: 'string', nullable: true },
        /** The PKCE challenge (S256). */
        codeChallenge: { type: 'string' },
        /** When the user signed in, in seconds since 1970. */
        authTime: { type: 'number' },
        /** How the user signed in, separated by spaces, e.g. `pwd otp`. */
        amr: { type: 'string' },
        /** The user's session version at the sign-in: ending their sessions ends what came of it. */
        sessionVersion: { type: 'number' },
        expiresAt: { type: 'number' },
        /** The resource (RFC 8707) the access tokens are for, their `aud`; empty: the client's ID (since version 18). */
        resource: { type: 'string', nullable: true },
      },
    },
    /**
     * A device's pending sign-in (the device authorization grant, RFC 8628; since version 13): `id` is the SHA-256
     * of the device code the device polls with, `userCode` the code the user types. The record goes when the device
     * gets its tokens, or its answer that the user denied.
     */
    oidcDeviceCode: {
      fields: {
        id: { type: 'string', primaryKey: true },
        /** The user code without its dash, e.g. `BCDFGHJK`. */
        userCode: { type: 'string', unique: true },
        clientId: { type: 'string', index: true },
        /** The scopes asked for, separated by spaces. */
        scope: { type: 'string' },
        /** `pending`, `approved` or `denied`. */
        status: { type: 'string' },
        /** The user who looked the code up, who alone can approve or deny it; empty until then. */
        userId: { type: 'string', nullable: true, index: true },
        /** When and how the approving user signed in, and their session version; empty until approved. */
        authTime: { type: 'number', nullable: true },
        amr: { type: 'string', nullable: true },
        sessionVersion: { type: 'number', nullable: true },
        createdAt: { type: 'number' },
        expiresAt: { type: 'number' },
        /** When the device last polled, so one that polls too often is told to slow down; 0 before the first poll. */
        lastPolledAt: { type: 'number' },
      },
    },
    /**
     * A nonce for the token exchange of a native app (since version 14): `id` is the SHA-256 of the nonce the app
     * gives to Google's sign-in. The record goes when the nonce is used, so it works once.
     */
    oidcNonce: {
      fields: {
        id: { type: 'string', primaryKey: true },
        clientId: { type: 'string', index: true },
        expiresAt: { type: 'number' },
      },
    },
    /**
     * A chain of refresh tokens of a client for a user (since version 12). Each use replaces its token: `hash`
     * is the SHA-256 of the one that works now. A token used twice ends the chain.
     */
    oidcRefreshToken: {
      fields: {
        id: { type: 'string', primaryKey: true },
        hash: { type: 'string' },
        clientId: { type: 'string', index: true },
        userId: { type: 'string', index: true },
        scope: { type: 'string' },
        authTime: { type: 'number' },
        amr: { type: 'string' },
        sessionVersion: { type: 'number' },
        createdAt: { type: 'number' },
        /** 30 days after its last use. */
        expiresAt: { type: 'number' },
        lastUsedAt: { type: 'number' },
        /** The resource (RFC 8707) the access tokens are for, their `aud`; empty: the client's ID (since version 18). */
        resource: { type: 'string', nullable: true },
      },
    },
    /**
     * What a user consented to give a third-party client (a chat app with a client ID metadata document; since
     * version 18): one record per user and client, `id` derived from both. It ends with the user's session version.
     */
    oidcConsent: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        /** The client ID, the URL of its metadata document. */
        clientId: { type: 'string' },
        /** The client's name as its metadata document named it. */
        name: { type: 'string' },
        /** Every scope the user consented to, separated by spaces. */
        scope: { type: 'string' },
        /** The user's session version when they consented: a newer one ends the consent. */
        sessionVersion: { type: 'number' },
        createdAt: { type: 'number' },
        updatedAt: { type: 'number' },
        /** When the client last got tokens with it, to the hour. */
        lastUsedAt: { type: 'number' },
      },
    },
    /**
     * An authorization request of a third-party client that waits for the user's consent on the app's page (since
     * version 18). `id` (`az_…`) is what the page gets; the record goes when the user decides.
     */
    oidcAuthorization: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        clientId: { type: 'string' },
        clientName: { type: 'string' },
        logoUri: { type: 'string', nullable: true },
        /** The request's parameters as JSON. */
        params: { type: 'string' },
        /** The scopes asked for, separated by spaces. */
        scope: { type: 'string' },
        expiresAt: { type: 'number', expiry: true },
      },
    },
    /**
     * A session of a user at a browser (since version 16): made at the sign-in, `id` (`ses_…`) is the `sid` its tokens
     * carry. Each renewal checks that it still exists and moves `expiresAt` on; ending the session deletes it, and so
     * does a sign-out. It records the device as madAuth saw it at the last renewal.
     */
    session: {
      fields: {
        id: { type: 'string', primaryKey: true },
        userId: { type: 'string', index: true },
        /** The user's session version when the session started or last changed it: an older one has ended. */
        sessionVersion: { type: 'number' },
        /** When the user signed in, in seconds since 1970; empty for a session from before madAuth 0.6 that did not say. */
        authTime: { type: 'number', nullable: true },
        /** How the user signed in, separated by spaces, e.g. `pwd otp`. */
        amr: { type: 'string' },
        /** The IP address of the browser, as CLIENT_IP_HEADER or the runtime tells it; empty if unknown. */
        ip: { type: 'string', nullable: true },
        /** The browser and the operating system, as read from the user agent, e.g. `Firefox` and `macOS`; empty if unknown. */
        browser: { type: 'string', nullable: true },
        os: { type: 'string', nullable: true },
        createdAt: { type: 'number' },
        /** When the session was last renewed (or started): within SESSION_TTL of the user's last activity. */
        renewedAt: { type: 'number' },
        /** When the renewal token runs out (SESSION_RENEWAL_TTL after the last renewal): the record can go then. */
        expiresAt: { type: 'number', expiry: true },
      },
    },
    /**
     * A setting, as JSON (since version 4): e.g. `methods`, which sign-in methods are on, which admins change at
     * runtime, or `initialAdmin`, the values of INITIAL_ADMIN_EMAIL that madAuth applied (see admins.ts).
     */
    setting: {
      fields: {
        id: { type: 'string', primaryKey: true },
        value: { type: 'string' },
        updatedAt: { type: 'number' },
        /** The address of the admin who set it; empty when madAuth set it by itself, or a command line before 0.6 did. */
        updatedBy: { type: 'string', nullable: true },
      },
    },
  },
} as const satisfies Schema;

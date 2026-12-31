import { importJWK } from 'jose';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { ConfigError, envVars, methodConfig, redactUrl } from './config.js';
import { loadConfig } from './load-config.js';
import { CLIENT_ID, WEBHOOK_SECRET, WEBHOOK_URL, signingKey } from './test/helpers.js';
import { createSqliteAdapter } from './store/sqlite.js';
import { generateWebhookKey } from './keys.js';
import { checkWebhookSecret, generateWebhookSecret, type WebhookKeySigner } from './webhooks.js';

const env = {
  MADAUTH_ISSUER: 'https://auth.example.com/',
  MADAUTH_KEY_SERVICE: 'local',
  MADAUTH_SIGNING_KEY: JSON.stringify(signingKey),
  ALLOWED_ORIGINS: 'https://app.example.com, https://admin.example.com/',
  GOOGLE_CLIENT_ID: CLIENT_ID,
  DATABASE_URL: 'sqlite::memory:',
};

describe('loadConfig', () => {
  it('starts with the methods madAuth before 0.6 saved with the app on its own: an admin chooses while it runs', async () => {
    const store = createSqliteAdapter(':memory:');
    await store.create('setting', { id: 'methods', value: '{"google":{},"password":{"secondFactor":"optional"},"totp":{}}', updatedAt: 1, updatedBy: null });

    // Refusing to start would leave nobody to choose: the admin API needs a running server.
    expect((await loadConfig(env, { store })).store).toBe(store);
  });

  it('INITIAL_ADMIN_EMAIL is an e-mail address, kept normalized', async () => {
    expect((await loadConfig({ ...env, INITIAL_ADMIN_EMAIL: ' Grace@Example.com ' })).initialAdminEmail).toBe('grace@example.com');
    expect((await loadConfig(env)).initialAdminEmail).toBeUndefined();
    await expect(loadConfig({ ...env, INITIAL_ADMIN_EMAIL: 'grace' })).rejects.toThrow(new ConfigError('INITIAL_ADMIN_EMAIL must be an e-mail address, e.g. you@example.com, but is "grace".'));
  });

  it('API_KEY_SCOPES_URL is an https URL, or http on the local machine', async () => {
    for (const url of ['https://app.example.com/api/scopes', 'http://localhost:3000/api-scopes.json']) {
      expect((await loadConfig({ ...env, API_KEY_SCOPES_URL: url })).apiKeyScopesUrl).toBe(url);
    }
    for (const url of ['http://app.example.com/api/scopes', 'scopes.json']) {
      await expect(loadConfig({ ...env, API_KEY_SCOPES_URL: url })).rejects.toThrow(new ConfigError(`API_KEY_SCOPES_URL must be an https URL (http only for localhost) but is "${url}".`));
    }
  });

  it('reads a valid configuration with defaults', async () => {
    const config = await loadConfig(env);

    expect(config).toEqual({
      issuer: 'https://auth.example.com',
      keyService: expect.any(Object),
      allowedOrigins: ['https://app.example.com', 'https://admin.example.com'],
      sessionTtlSeconds: 28800,
      renewalTtlSeconds: 2592000,
      impersonationTtlSeconds: 1800,
      cookieDomain: undefined,
      authenticatorIssuer: undefined,
      google: { clientId: CLIENT_ID, clientSecret: undefined },
      store: expect.any(Object),
      password: undefined,
      webhook: undefined,
    });
    expect(await config.store.findOne('user', { id: 'x' })).toBeNull();
    // The local key service, from MADAUTH_SIGNING_KEY.
    expect((await config.keyService.verificationKeys()).map((key) => key.kid)).toEqual([signingKey.kid]);
  });

  it('needs DATABASE_URL: every user is stored, whichever way they sign in', async () => {
    await expect(loadConfig({ ...env, DATABASE_URL: undefined })).rejects.toThrow(/DATABASE_URL is not set.*sqlite:\.\/madauth\.db/s);
  });

  it('accepts values wrapped in quotes, as Docker’s --env-file passes them', async () => {
    const config = await loadConfig({ ...env, MADAUTH_SIGNING_KEY: `'${JSON.stringify(signingKey)}'`, GOOGLE_CLIENT_ID: `"${CLIENT_ID}"` });

    expect((await config.keyService.verificationKeys())[0]).toMatchObject({ kid: signingKey.kid, x: signingKey.x });
    expect(config.google?.clientId).toBe(CLIENT_ID);
  });

  it('MADAUTH_KEY_SERVICE is required: aws-kms, or local with a warning; aws-kms takes no MADAUTH_SIGNING_KEY', async () => {
    await expect(loadConfig({ ...env, MADAUTH_KEY_SERVICE: undefined })).rejects.toThrow(/MADAUTH_KEY_SERVICE is not set\..*set MADAUTH_KEY_SERVICE=local to keep using yours/s);
    await expect(loadConfig({ ...env, MADAUTH_KEY_SERVICE: 'vault' })).rejects.toThrow(/MADAUTH_KEY_SERVICE must be aws-kms, vault-transit or local, but is "vault"/);
    await expect(loadConfig({ ...env, MADAUTH_KEY_SERVICE: 'aws-kms' })).rejects.toThrow(
      /MADAUTH_SIGNING_KEY is set, but with MADAUTH_KEY_SERVICE=aws-kms the keys are in KMS and in no variable: remove it/,
    );
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    await loadConfig(env);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining("MADAUTH_KEY_SERVICE=local: madAuth's keys are in this process's memory"));
    warn.mockRestore();
  });

  it('X6: names a missing variable', async () => {
    await expect(loadConfig({ ...env, ALLOWED_ORIGINS: '' })).rejects.toThrow(
      new ConfigError('ALLOWED_ORIGINS is not set. See docs/server.md.'),
    );
  });

  it('X6: prints a freshly generated, usable key when MADAUTH_SIGNING_KEY is missing', async () => {
    const error = await loadConfig({ ...env, MADAUTH_SIGNING_KEY: undefined }).catch((e: Error) => e);

    expect(error).toBeInstanceOf(ConfigError);
    const set = JSON.parse((error as Error).message.match(/MADAUTH_SIGNING_KEY='(.*)'/)![1]);
    // The session key and the webhook key (v1a).
    expect(set.keys).toEqual([expect.objectContaining({ kty: 'EC', crv: 'P-256', alg: 'ES256' }), expect.objectContaining({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519' })]);
    await expect(importJWK(set.keys[0], 'ES256')).resolves.toBeTruthy();
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: JSON.stringify(set) })).resolves.toBeTruthy();
  });

  it('X6: rejects an invalid signing key', async () => {
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: 'nope' })).rejects.toThrow(/MADAUTH_SIGNING_KEY is not valid JSON/);
    const { d: _d, ...publicKey } = signingKey;
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: JSON.stringify(publicKey) })).rejects.toThrow(
      /MADAUTH_SIGNING_KEY must be a private EC P-256 JWK/,
    );
    // A key set: each key private, none twice.
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: JSON.stringify({ keys: [signingKey, publicKey] }) })).rejects.toThrow(
      /MADAUTH_SIGNING_KEY has a key \(number 2\) that must be a private EC P-256 JWK/,
    );
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: JSON.stringify({ keys: [signingKey, signingKey] }) })).rejects.toThrow(/has the same key twice/);
    await expect(loadConfig({ ...env, MADAUTH_SIGNING_KEY: JSON.stringify({ keys: [] }) })).rejects.toThrow(/must be a private JWK, or a set of them/);
  });

  it('rejects an invalid origin, client ID or session TTL', async () => {
    await expect(loadConfig({ ...env, ALLOWED_ORIGINS: 'app.example.com' })).rejects.toThrow(/ALLOWED_ORIGINS/);
    await expect(loadConfig({ ...env, GOOGLE_CLIENT_ID: 'abc' })).rejects.toThrow(/GOOGLE_CLIENT_ID must end with/);
    await expect(loadConfig({ ...env, SESSION_TTL: '5' })).rejects.toThrow(/SESSION_TTL/);
  });

  it('A14: starts without any sign-in method: providers are added in the store, first with the setup token', async () => {
    const config = await loadConfig({ ...env, GOOGLE_CLIENT_ID: undefined });
    expect(config.google).toBeUndefined();
    expect(config.password).toBeUndefined();
  });

  const hook = { WEBHOOK_URL, WEBHOOK_SECRET, WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset' };

  it('A14: GitHub sign-in takes the client ID and the secret of the OAuth App together, and counts as a sign-in method', async () => {
    const github = { GITHUB_CLIENT_ID: 'Iv1.abc', GITHUB_CLIENT_SECRET: 'shh' };

    const config = await loadConfig({ ...env, GOOGLE_CLIENT_ID: undefined, ...github });

    expect(config.github).toEqual({ clientId: 'Iv1.abc', clientSecret: 'shh' });
    expect(config.google).toBeUndefined();
    expect((await loadConfig({ ...env, ...github })).github).toEqual({ clientId: 'Iv1.abc', clientSecret: 'shh' });
    expect((await loadConfig(env)).github).toBeUndefined();
    await expect(loadConfig({ ...env, GITHUB_CLIENT_ID: 'Iv1.abc' })).rejects.toThrow(/GITHUB_CLIENT_ID needs GITHUB_CLIENT_SECRET/);
    // A secret alone is ignored, like Google's: a secrets store may hold one for a server that has GitHub off.
    expect((await loadConfig({ ...env, GITHUB_CLIENT_SECRET: 'shh' })).github).toBeUndefined();
  });

  it('A14: turns on e-mail & password sign-in with a webhook that sends the e-mails', async () => {
    const config = await loadConfig({ ...env, ...hook, GOOGLE_CLIENT_ID: undefined });

    expect(config.google).toBeUndefined();
    expect(config.password).toEqual({});
    expect(config.webhook).toEqual({ url: WEBHOOK_URL, secret: WEBHOOK_SECRET, events: new Set(['email.send_verification', 'email.send_password_reset']) });
  });

  it('A14: names what is missing or wrong for e-mail & password sign-in', async () => {
    const error = await loadConfig({ ...env, ...hook, DATABASE_URL: 'mongodb://madauth:secret@db/madauth' }).catch((e: Error) => e);

    expect(error).toBeInstanceOf(ConfigError);
    expect((error as Error).message).toMatch(/must start with "sqlite:".*"postgres:\/\/".*"mysql:\/\/".*or "dynamodb:".*own store adapter/s);
    expect((error as Error).message).toContain('"mongodb://db/madauth"');
  });

  it('DATABASE_URL=postgres://… opens the Postgres adapter at start-up, and never prints the password', async () => {
    const error = await loadConfig({ ...env, ...hook, DATABASE_URL: 'postgres://madauth:secret@127.0.0.1:1/madauth' }).catch((e: Error) => e);

    expect(error).toBeInstanceOf(ConfigError);
    expect((error as Error).message).toMatch(/^DATABASE_URL: could not use "postgres:\/\/127\.0\.0\.1:1\/madauth": .*ECONNREFUSED/);
    expect((error as Error).message).not.toContain('secret');
  });

  it('DATABASE_URL=mysql://… or mariadb://… opens the MySQL adapter at start-up, and never prints the password', async () => {
    for (const scheme of ['mysql', 'mariadb']) {
      const error = await loadConfig({ ...env, ...hook, DATABASE_URL: `${scheme}://madauth:secret@127.0.0.1:1/madauth` }).catch((e: Error) => e);

      expect(error).toBeInstanceOf(ConfigError);
      expect((error as Error).message).toMatch(new RegExp(`^DATABASE_URL: could not use "${scheme}://127\\.0\\.0\\.1:1/madauth": .*ECONNREFUSED`));
      expect((error as Error).message).not.toContain('secret');
    }
    // A host with several addresses fails with a code and an empty message.
    await expect(loadConfig({ ...env, ...hook, DATABASE_URL: 'mysql://madauth:secret@localhost:1/madauth' })).rejects.toThrow(/ECONNREFUSED/);
  });

  it('never prints a password of DATABASE_URL, wherever it is in the URL', async () => {
    const messageFor = async (url: string) => ((await loadConfig({ ...env, ...hook, DATABASE_URL: url }).catch((e: Error) => e)) as Error).message;

    for (const scheme of ['mysql', 'mariadb', 'postgres', 'postgresql']) {
      expect(await messageFor(`${scheme}://127.0.0.1:1/madauth?user=u&password=secret#secret`)).toMatch(new RegExp(`^DATABASE_URL: could not use "${scheme}://127\\.0\\.0\\.1:1/madauth": (?!.*secret)`, 's'));
      // Special characters that were not encoded: the parts of the password end up anywhere.
      for (const rest of ['u:secret/x@127.0.0.1:1/d', 'u:1/secret@127.0.0.1:1/d', 'u:1?secret@127.0.0.1:1/d', 'u:1#secret@127.0.0.1:1/d', '127.0.0.1:1/d?password=x@secret']) {
        expect(redactUrl(`${scheme}://${rest}`)).toBe(`${scheme}://…`);
      }
    }
    for (const url of ['mysql://127.0.0.1:1/d?password=secret&ssl-mode=x', 'mysql://127.0.0.1:1/d?password=secret&ssl-ca=/ca.pem', 'mysql://127.0.0.1:1/d?password=secret&connectionLimit=0', 'mongodb://db/madauth?password=secret', 'mongodb://u:secret@a,b/madauth', 'postgres:u:secret@db/madauth']) {
      const message = await messageFor(url);
      expect(message).toContain('DATABASE_URL');
      expect(message).not.toContain('secret');
    }
    expect(redactUrl('madauth.db')).toBe('madauth.db');
  });

  it('DATABASE_MIGRATE is true or false, and only for Postgres and MySQL', async () => {
    const postgres = { ...env, DATABASE_URL: 'postgres://127.0.0.1:1/madauth' };
    await expect(loadConfig({ ...postgres, DATABASE_MIGRATE: 'maybe' })).rejects.toThrow(new ConfigError('DATABASE_MIGRATE must be true or false but is "maybe".'));
    await expect(loadConfig({ ...env, DATABASE_MIGRATE: 'false' })).rejects.toThrow(/DATABASE_MIGRATE is only for DATABASE_URL=postgres/);
    await expect(loadConfig({ ...env, DATABASE_MIGRATE: 'false' }, { store: createSqliteAdapter(':memory:') })).rejects.toThrow(/only for DATABASE_URL=postgres/);
    // With these it reaches the database (here: none).
    await expect(loadConfig({ ...postgres, DATABASE_MIGRATE: 'false' })).rejects.toThrow(/could not use/);
    await expect(loadConfig({ ...env, DATABASE_URL: 'mysql://127.0.0.1:1/madauth', DATABASE_MIGRATE: 'false' })).rejects.toThrow(/could not use/);
  });

  // Needs a database, like the adapter's own tests (see store/postgres.test.ts).
  it.skipIf(!process.env.POSTGRES_TEST_URL)('DATABASE_URL takes both forms of a Postgres URL, as e.g. CloudNativePG writes it', async () => {
    const { default: pg } = await import('pg');
    const admin = new pg.Client({ connectionString: process.env.POSTGRES_TEST_URL });
    await admin.connect();
    const schema = `madauth_test_config_${Date.now().toString(36)}`;
    await admin.query(`CREATE SCHEMA ${schema}`);
    const inSchema = (scheme: string) => {
      const url = new URL(process.env.POSTGRES_TEST_URL!);
      url.searchParams.set('options', `-c search_path=${schema}`);
      return url.href.replace(/^[a-z]+:/, scheme);
    };

    try {
      for (const scheme of ['postgres:', 'postgresql:']) {
        const { store } = await loadConfig({ ...env, ...hook, DATABASE_URL: inSchema(scheme) });
        expect(await store.findOne('user', { id: 'usr_missing' })).toBe(null);
        await (store as unknown as { close(): Promise<void> }).close();
      }
    } finally {
      await admin.query(`DROP SCHEMA ${schema} CASCADE`);
      await admin.end();
    }
  });

  it('DATABASE_URL=dynamodb:<table> uses the DynamoDB adapter, which only reaches AWS on first use', async () => {
    const config = await loadConfig({ ...env, ...hook, DATABASE_URL: 'dynamodb:madauth' });

    expect(config.store).toBeDefined();
    await expect(loadConfig({ ...env, ...hook, DATABASE_URL: 'dynamodb:' })).rejects.toThrow(/needs a table name/);
    await expect(loadConfig({ ...env, ...hook, DATABASE_URL: 'dynamodb://madauth' })).rejects.toThrow(/DynamoDB table name/);
  });

  it('K7: without a webhook there is no e-mail & password sign-in, and Google alone is fine', async () => {
    expect((await loadConfig(env)).password).toBeUndefined();
  });

  it('K7: prints a usable secret when WEBHOOK_SECRET is missing, and rejects a bad one', async () => {
    const error = await loadConfig({ ...env, WEBHOOK_URL }).catch((e: Error) => e);

    expect(error).toBeInstanceOf(ConfigError);
    const secret = (error as Error).message.match(/WEBHOOK_SECRET=(\S+)/)![1];
    expect(checkWebhookSecret(secret)).toBeNull();
    await expect(loadConfig({ ...env, WEBHOOK_URL, WEBHOOK_SECRET: 'not-a-secret' })).rejects.toThrow(/WEBHOOK_SECRET must start with/);
  });

  it('K8: an Ed25519 key in the key service signs the calls (v1a), without WEBHOOK_SECRET or next to it; AWS IAM leaves it out', async () => {
    const withKey = { ...env, MADAUTH_SIGNING_KEY: JSON.stringify({ keys: [signingKey, await generateWebhookKey()] }) };
    const hook = { WEBHOOK_URL, WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset' };

    const keyOnly = await loadConfig({ ...withKey, ...hook });
    expect(keyOnly.webhook).toEqual({ url: WEBHOOK_URL, events: expect.any(Set), ed25519: expect.any(Function) });
    expect(keyOnly.password).toEqual({});
    const { ed25519 } = keyOnly.webhook as { ed25519: WebhookKeySigner };
    expect(await ed25519(new Uint8Array([1]))).toEqual({ signature: expect.any(Uint8Array) });
    // With AWS IAM, AWS checks the caller: no v1a signature.
    const iamUrl = 'https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.eu-central-1.on.aws/';
    expect((await loadConfig({ ...withKey, ...hook, WEBHOOK_URL: iamUrl, WEBHOOK_AUTH: 'aws-iam' })).webhook).toEqual({ url: iamUrl, events: expect.any(Set), awsIam: expect.any(Function) });
    // Both while receivers move from the secret to the key, the previous secret too.
    const previous = generateWebhookSecret();
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect((await loadConfig({ ...withKey, ...hook, WEBHOOK_SECRET, WEBHOOK_PREVIOUS_SECRET: previous })).webhook).toMatchObject({
      ed25519: expect.any(Function),
      secret: WEBHOOK_SECRET,
      previousSecret: previous,
    });
    vi.restoreAllMocks();
    // A previous secret alone is a mistake.
    await expect(loadConfig({ ...withKey, ...hook, WEBHOOK_PREVIOUS_SECRET: previous })).rejects.toThrow(/WEBHOOK_PREVIOUS_SECRET is set without WEBHOOK_SECRET/);
    // Neither: the error says how to add a key, and offers a secret.
    await expect(loadConfig({ ...env, ...hook })).rejects.toThrow(/the key service has no webhook key and WEBHOOK_SECRET is not set.*generate-key --ed25519/s);
  });

  it('K7: WEBHOOK_AUTH=aws-iam signs the calls to a Function URL with AWS IAM, and takes no WEBHOOK_SECRET', async () => {
    const url = 'https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.eu-central-1.on.aws/';
    const iam = { WEBHOOK_URL: url, WEBHOOK_AUTH: 'aws-iam', WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset' };

    const config = await loadConfig({ ...env, ...iam, GOOGLE_CLIENT_ID: undefined });

    expect(config.webhook).toEqual({ url, events: new Set(['email.send_verification', 'email.send_password_reset']), awsIam: expect.any(Function) });
    expect(config.password).toEqual({});
    // Both at once is refused, as MADAUTH_SIGNING_KEY is with aws-kms: no secret stays in a variable.
    await expect(loadConfig({ ...env, ...iam, WEBHOOK_SECRET })).rejects.toThrow(
      /WEBHOOK_SECRET is set, but with WEBHOOK_AUTH=aws-iam madAuth signs the webhook calls with its AWS role and no secret: remove it/,
    );
    // The region is the Function URL's.
    await expect(loadConfig({ ...env, ...iam, WEBHOOK_URL: 'https://hooks.example.com/x' })).rejects.toThrow(
      'WEBHOOK_AUTH=aws-iam signs the calls for a Lambda Function URL with AWS_IAM auth, so WEBHOOK_URL must be one, e.g. https://<id>.lambda-url.<region>.on.aws/, but is "https://hooks.example.com/x".',
    );
    await expect(loadConfig({ ...env, ...iam, WEBHOOK_PREVIOUS_SECRET: generateWebhookSecret() })).rejects.toThrow(
      /WEBHOOK_PREVIOUS_SECRET is set, but with WEBHOOK_AUTH=aws-iam madAuth signs the webhook calls with its AWS role and no secret: remove it/,
    );
    await expect(loadConfig({ ...env, ...iam, WEBHOOK_SECRET, WEBHOOK_PREVIOUS_SECRET: generateWebhookSecret() })).rejects.toThrow(
      /WEBHOOK_SECRET and WEBHOOK_PREVIOUS_SECRET are set, but .*: remove them/,
    );
    await expect(loadConfig({ ...env, WEBHOOK_AUTH: 'aws-iam' })).rejects.toThrow(
      new ConfigError('WEBHOOK_SECRET, WEBHOOK_PREVIOUS_SECRET, WEBHOOK_AUTH and WEBHOOK_EVENTS need WEBHOOK_URL.'),
    );
  });

  it('K7: WEBHOOK_PREVIOUS_SECRET signs the calls too while the secret is changed, with a warning; a bad one is refused', async () => {
    const previous = generateWebhookSecret();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    expect((await loadConfig({ ...env, ...hook, WEBHOOK_PREVIOUS_SECRET: previous })).webhook).toMatchObject({ secret: WEBHOOK_SECRET, previousSecret: previous });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('WEBHOOK_PREVIOUS_SECRET is set: every webhook call is signed with it and with WEBHOOK_SECRET'));
    warn.mockClear();
    // Without it, nothing is said.
    expect((await loadConfig({ ...env, ...hook })).webhook).not.toHaveProperty('previousSecret');
    expect(warn).not.toHaveBeenCalledWith(expect.stringContaining('WEBHOOK_PREVIOUS_SECRET'));
    warn.mockRestore();

    await expect(loadConfig({ ...env, ...hook, WEBHOOK_PREVIOUS_SECRET: 'not-a-secret' })).rejects.toThrow(/WEBHOOK_PREVIOUS_SECRET must start with/);
    await expect(loadConfig({ ...env, WEBHOOK_PREVIOUS_SECRET: previous })).rejects.toThrow(/need WEBHOOK_URL/);
  });

  it('K7: without WEBHOOK_AUTH the calls are signed with WEBHOOK_SECRET; another value is refused', async () => {
    expect((await loadConfig({ ...env, ...hook })).webhook).toEqual({ url: WEBHOOK_URL, secret: WEBHOOK_SECRET, events: new Set(['email.send_verification', 'email.send_password_reset']) });
    // Empty, as Docker's --env-file keeps it, it is not set.
    expect((await loadConfig({ ...env, ...hook, WEBHOOK_AUTH: '""' })).webhook).toMatchObject({ secret: WEBHOOK_SECRET });
    for (const value of ['secret', 'AWS-IAM', 'iam']) {
      await expect(loadConfig({ ...env, ...hook, WEBHOOK_AUTH: value })).rejects.toThrow(
        new ConfigError(`WEBHOOK_AUTH must be aws-iam, or not set to sign the calls with the webhook key or WEBHOOK_SECRET, but is "${value}".`),
      );
    }
  });

  it('K7: the webhook must use https, except on the local machine', async () => {
    await expect(loadConfig({ ...env, ...hook, WEBHOOK_URL: 'http://hooks.example.com/x' })).rejects.toThrow(/must be an https URL/);
    for (const url of ['http://localhost:8790/webhook', 'http://127.0.0.1:8790/', 'http://host.docker.internal:8790/webhook']) {
      expect((await loadConfig({ ...env, ...hook, WEBHOOK_URL: url })).webhook?.url).toBe(url);
    }
  });

  it('K6: WEBHOOK_EVENTS lists the types that are sent and rejects unknown ones', async () => {
    const config = await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'user.email_verified, user.signed_up' });

    expect(config.webhook?.events).toEqual(new Set(['user.email_verified', 'user.signed_up']));
    await expect(loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'user.renamed' })).rejects.toThrow(/unknown type user.renamed/);
  });

  it('K6: a webhook without WEBHOOK_EVENTS is an error that says what to set', async () => {
    const withDb = { ...env, WEBHOOK_URL, WEBHOOK_SECRET, DATABASE_URL: 'sqlite::memory:' };

    const error = await loadConfig(withDb).catch((e: Error) => e);

    expect(error).toBeInstanceOf(ConfigError);
    expect((error as Error).message).toContain('\n\nWEBHOOK_EVENTS=email.send_verification,email.send_password_reset,email.send_signin_link,email.send_already_registered,email.send_password_reset_no_password\n\n');
    await expect(loadConfig({ ...withDb, WEBHOOK_EVENTS: ' , ' })).rejects.toThrow(/WEBHOOK_EVENTS is not set/);
    // Without e-mail & password sign-in no e-mail type is needed, but the list still is.
    await expect(loadConfig({ ...env, WEBHOOK_URL, WEBHOOK_SECRET })).rejects.toThrow(/WEBHOOK_EVENTS is not set.*WEBHOOK_EVENTS=user.signed_in/s);
  });

  it('K6: e-mail & password sign-in is on exactly when email.send_verification and email.send_password_reset are among the events', async () => {
    expect((await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'email.send_verification,user.signed_up' })).password).toBeUndefined();
    expect((await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'email.send_password_reset,email.send_verification' })).password).toEqual({});
    // A receiver that only wants events, on a Google-only server.
    expect((await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'user.signed_in' })).password).toBeUndefined();
    expect((await loadConfig({ ...env, ...hook, GOOGLE_CLIENT_ID: undefined, WEBHOOK_EVENTS: 'user.signed_in' })).password).toBeUndefined();
  });

  it('K6: the e-mail link is configured exactly when email.send_signin_link is among the events, and counts as a way to create users', async () => {
    const linkOnly = await loadConfig({ ...env, ...hook, GOOGLE_CLIENT_ID: undefined, WEBHOOK_EVENTS: 'email.send_signin_link' });
    expect(linkOnly.password).toBeUndefined();
    expect(methodConfig(linkOnly)).toEqual({ google: undefined, password: undefined, emailVerification: false, emailLink: true, sms: false });
    expect(methodConfig(await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset' }))).toMatchObject({ emailLink: false });
  });

  it('K6: names the new name of a type that was renamed', async () => {
    await expect(loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: 'email.send_verification,password.reset' })).rejects.toThrow(
      /unknown type password.reset. password.reset is now user.password_reset/,
    );
    // The names of madAuth 0.5: each says what it is now, and user.created what replaces it.
    const old = 'email.verify,email.reset,email.signin,email.already_registered,email.no_password,sms.code,signup.before,user.created,email.verified,email.password_reset,totp.enabled,totp.disabled,sms.enabled,sms.disabled,totp.recovery_code_used';
    const message = String(await loadConfig({ ...env, ...hook, WEBHOOK_EVENTS: old }).catch((e: Error) => e.message));
    for (const hint of [
      'email.verify is now email.send_verification',
      'email.reset is now email.send_password_reset',
      'email.signin is now email.send_signin_link',
      'email.already_registered is now email.send_already_registered',
      'email.no_password is now email.send_password_reset_no_password',
      'sms.code is now sms.send_code',
      'signup.before is now user.signing_up',
      'user.created is gone: user.signed_up tells when a user can sign in',
      'email.verified is now user.email_verified',
      'email.password_reset is now user.password_reset',
      'totp.enabled is now user.second_factor_enabled (with method "authenticator")',
      'sms.disabled is now user.second_factor_disabled (with method "sms")',
      'totp.recovery_code_used is now user.recovery_code_used',
    ]) {
      expect(message).toContain(hint);
    }
  });

  it('SESSION_RENEWAL_TTL is 30 days by default and never shorter than SESSION_TTL', async () => {
    expect((await loadConfig({ ...env, SESSION_TTL: '900', SESSION_RENEWAL_TTL: '86400' })).renewalTtlSeconds).toBe(86400);
    // A session token that lives longer than 30 days can be renewed for as long as it lives.
    expect((await loadConfig({ ...env, SESSION_TTL: '5184000' })).renewalTtlSeconds).toBe(5184000);
    await expect(loadConfig({ ...env, SESSION_TTL: '3600', SESSION_RENEWAL_TTL: '600' })).rejects.toThrow(
      /SESSION_RENEWAL_TTL must be .* not less than SESSION_TTL \(3600\)/,
    );
    await expect(loadConfig({ ...env, SESSION_RENEWAL_TTL: 'soon' })).rejects.toThrow(/SESSION_RENEWAL_TTL/);
  });

  it('A16: a store passed in replaces DATABASE_URL', async () => {
    const store = createSqliteAdapter(':memory:');

    const config = await loadConfig({ ...env, ...hook }, { store });

    expect(config.store).toBe(store);
  });

  it('refuses to start with PASSWORD_MIN_LENGTH, which is a setting now, and says how to set it', async () => {
    await expect(loadConfig({ ...env, ...hook, PASSWORD_MIN_LENGTH: '12' })).rejects.toThrow(
      /PASSWORD_MIN_LENGTH was removed.*Madauth\.admin\.setSettings\(\{ password: \{ minLength: 12 \} \}\)/,
    );
  });

  it('refuses to start with TOTP_ISSUER, which is AUTHENTICATOR_ISSUER now', async () => {
    await expect(loadConfig({ ...env, ...hook, TOTP_ISSUER: 'My App' })).rejects.toThrow(/TOTP_ISSUER is now AUTHENTICATOR_ISSUER/);
    // Empty, as Docker's --env-file keeps it (quotes and all), it is not set.
    expect((await loadConfig({ ...env, ...hook, TOTP_ISSUER: '""' })).authenticatorIssuer).toBeUndefined();
    expect((await loadConfig({ ...env, ...hook, AUTHENTICATOR_ISSUER: 'My App' })).authenticatorIssuer).toBe('My App');
  });

  it('documents every environment variable in docs/server.md', () => {
    const docs = readFileSync(new URL('../../../docs/server.md', import.meta.url), 'utf8');
    for (const name of Object.keys(envVars)) expect(docs).toContain(`\`${name}\``);
  });
});

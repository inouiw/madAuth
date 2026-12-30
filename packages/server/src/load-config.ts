// The configuration on Node, in Docker, on AWS Lambda and on Azure Functions: config.ts with the built-in stores, AWS
// KMS and AWS IAM. The drivers and the AWS SDKs are loaded only when a setting needs them.
import { readFile } from 'node:fs/promises';
import { awsIamSignerFromSdk, functionUrlRegion } from './aws-iam.js';
import { createAwsKmsKeyService, deploymentOf, kmsFromSdk } from './aws-kms.js';
import { ConfigError, MYSQL_URL, POSTGRES_URL, readConfig, redactUrl, type ConfigOverrides, type MadauthConfig, type Runtime } from './config.js';
import type { KeyService } from './key-service.js';
import type { StoreAdapter } from './store/schema.js';
import type { WebhookAuth } from './webhooks.js';

/**
 * Reads and validates the madAuth configuration from environment variables. Throws a {@link ConfigError}
 * naming the variable that is missing or invalid.
 */
export async function loadConfig(env: Record<string, string | undefined>, overrides: ConfigOverrides = {}): Promise<MadauthConfig> {
  return readConfig(nodeRuntime, env, overrides);
}

/**
 * `DATABASE_URL=sqlite:<path>`, `postgres://…`, `mysql://…` or `dynamodb:<table>` creates the built-in adapter, just as
 * passing it as `store` would.
 */
async function openStore(url: string, options: { migrate: boolean }): Promise<StoreAdapter> {
  if (url.startsWith('dynamodb:')) return dynamoDbStore(url.slice('dynamodb:'.length));
  if (POSTGRES_URL.test(url)) return postgresStore(url, options);
  if (MYSQL_URL.test(url)) return mysqlStore(url, options);
  if (url.startsWith('d1:')) throw new ConfigError('DATABASE_URL=d1: is Cloudflare D1, which only a Worker can reach: see "Cloudflare Workers" in docs/server.md.');
  if (!url.startsWith('sqlite:')) {
    throw new ConfigError(
      `DATABASE_URL must start with "sqlite:" (e.g. sqlite:/data/madauth.db), "postgres://" or "postgresql://" ` +
        `(e.g. postgres://madauth:<password>@db:5432/madauth), "mysql://" or "mariadb://" ` +
        `(e.g. mysql://madauth:<password>@db:3306/madauth) or "dynamodb:" (e.g. dynamodb:madauth) but is ` +
        `"${redactUrl(url)}". For other databases, pass your own store adapter (see "Custom store adapter" in docs/server.md).`,
    );
  }
  const path = url.slice('sqlite:'.length);
  if (!path) throw new ConfigError('DATABASE_URL needs a file path, e.g. sqlite:/data/madauth.db');
  const { createSqliteAdapter } = await import('./store/sqlite.js');
  try {
    return createSqliteAdapter(path);
  } catch (e) {
    throw new ConfigError(`DATABASE_URL: could not open "${path}": ${(e as Error).message}`);
  }
}

async function postgresStore(url: string, options: { migrate: boolean }): Promise<StoreAdapter> {
  // Checked here, so a missing package stops the start-up with a hint.
  const pg = await import('pg').catch((e: unknown) => e as Error);
  if (pg instanceof Error) {
    throw new ConfigError(`DATABASE_URL=postgres:// needs the pg package. Install it next to madAuth: npm install pg (${pg.message})`);
  }
  const { openPostgresAdapter } = await import('./store/postgres.js');
  const opened = await openPostgresAdapter(url, options).catch((e: unknown) => e as Error);
  if (opened instanceof Error) {
    // Unreachable, or tables madAuth can't use. The driver's messages name the host, never the password.
    throw new ConfigError(`DATABASE_URL: could not use "${redactUrl(url)}": ${opened.message}`);
  }
  return opened;
}

async function mysqlStore(url: string, options: { migrate: boolean }): Promise<StoreAdapter> {
  const mysql = await import('mysql2/promise').catch((e: unknown) => e as Error);
  if (mysql instanceof Error) {
    throw new ConfigError(`DATABASE_URL=mysql:// needs the mysql2 package. Install it next to madAuth: npm install mysql2 (${mysql.message})`);
  }
  const { openMysqlAdapter } = await import('./store/mysql.js');
  const opened = await openMysqlAdapter(url, options).catch((e: unknown) => e as NodeJS.ErrnoException);
  if (opened instanceof Error) {
    // Unreachable, or tables madAuth can't use. The driver's messages name the user and the host, never the password;
    // for a host with several addresses, e.g. localhost, it has only a code.
    throw new ConfigError(`DATABASE_URL: could not use "${redactUrl(url)}": ${opened.message || opened.code}`);
  }
  return opened;
}

async function dynamoDbStore(tableName: string): Promise<StoreAdapter> {
  if (!tableName) throw new ConfigError('DATABASE_URL needs a table name, e.g. dynamodb:madauth');
  if (!/^[\w.-]{3,255}$/.test(tableName)) {
    throw new ConfigError(
      `DATABASE_URL=dynamodb: needs a DynamoDB table name (3 to 255 letters, digits, _ . -) but has "${tableName}"`,
    );
  }
  // The adapter loads the AWS SDK on first use; check here that it is installed, so a missing package
  // stops the start-up instead of the first sign-in.
  try {
    await import('@aws-sdk/client-dynamodb');
  } catch (e) {
    throw new ConfigError(
      'DATABASE_URL=dynamodb: needs the AWS SDK. Install it next to madAuth: npm install @aws-sdk/client-dynamodb ' +
        `(${(e as Error).message})`,
    );
  }
  const { createDynamoDbAdapter } = await import('./store/dynamodb.js');
  return createDynamoDbAdapter({ tableName });
}

async function awsKmsKeyService(issuer: string): Promise<KeyService> {
  const sdk = await kmsFromSdk();
  if ('problem' in sdk) throw new ConfigError(`MADAUTH_KEY_SERVICE=aws-kms: ${sdk.problem}. AWS Lambda has the SDK; elsewhere, install it next to madAuth.`);
  const made = await createAwsKmsKeyService(sdk.kms, deploymentOf(issuer));
  if ('problem' in made) throw new ConfigError(`MADAUTH_KEY_SERVICE=aws-kms: ${made.problem}. See "AWS KMS" in docs/server.md.`);
  return made.keyService;
}

async function awsIamSigner(url: string): Promise<WebhookAuth> {
  const region = functionUrlRegion(url);
  if (!region) {
    throw new ConfigError(
      `WEBHOOK_AUTH=aws-iam signs the calls for a Lambda Function URL with AWS_IAM auth, so WEBHOOK_URL must be one, e.g. https://<id>.lambda-url.<region>.on.aws/, but is "${url}".`,
    );
  }
  const sdk = await awsIamSignerFromSdk(region);
  if ('problem' in sdk) throw new ConfigError(`WEBHOOK_AUTH=aws-iam: ${sdk.problem}. AWS Lambda has the SDK; elsewhere, install it next to madAuth.`);
  return { awsIam: sdk.signer };
}

const nodeRuntime: Runtime = {
  databaseUrls:
    'DATABASE_URL=sqlite:./madauth.db, DATABASE_URL=postgres://<user>:<password>@<host>/<database>, ' +
    'DATABASE_URL=mysql://<user>:<password>@<host>/<database> or DATABASE_URL=dynamodb:<table>',
  openStore,
  awsKmsKeyService,
  awsIamSigner,
  readTextFile: (path) => readFile(path, 'utf8'),
};

import type { Hono } from 'hono';
import { createApp } from '../app.js';
import { ConfigError, readConfig, redactUrl, type Env, type Runtime } from '../config.js';
import { announceSetupOf } from '../setup.js';
import { openD1Adapter, type D1DatabaseLike } from '../store/d1.js';
import type { StoreAdapter } from '../store/schema.js';

/** What a Worker gets as `env`: its variables, secrets and bindings, by name. */
export type WorkerBindings = Record<string, unknown>;

/** What madAuth uses of a request's `ctx` (`ExecutionContext`). */
export interface WorkerContext {
  waitUntil(promise: Promise<unknown>): void;
}

/** The module Worker that madAuth is: a Worker's default export. */
export interface MadauthWorker {
  fetch(request: Request, env: object, ctx: WorkerContext): Promise<Response>;
}

export interface WorkerOptions {
  /** Your own store adapter, or a function that makes it from the Worker's bindings; replaces DATABASE_URL. */
  store?: StoreAdapter | ((bindings: WorkerBindings) => StoreAdapter | Promise<StoreAdapter>);
  /**
   * Loads the settings from elsewhere than the Worker's variables and secrets, e.g. from the Secrets Store. The function
   * runs once per instance, before its first request.
   */
  env?: (bindings: WorkerBindings) => Env | Promise<Env>;
}

/**
 * How long a start may take before a later request begins another one. A start lives on in the request that began it,
 * at most 30 seconds after its browser is gone; when Cloudflare ends that request, the start never settles.
 */
const START_TIMEOUT_MS = 30_000;

/** The header with the browser's IP address, which Cloudflare sets and a browser can't. */
const CLIENT_IP_HEADER = 'cf-connecting-ip';

/** What of the bindings are settings: variables and secrets are strings, or numbers and booleans from the Wrangler file. */
const settingsOf = (bindings: WorkerBindings): Env =>
  Object.fromEntries(
    Object.entries(bindings).flatMap(([name, value]) => (['string', 'number', 'boolean'].includes(typeof value) ? [[name, String(value)]] : [])),
  );

const isD1 = (binding: unknown): binding is D1DatabaseLike =>
  !!binding && typeof binding === 'object' && 'prepare' in binding && 'batch' in binding;

async function openStore(url: string, bindings: WorkerBindings): Promise<StoreAdapter> {
  if (!url.startsWith('d1:')) {
    throw new ConfigError(
      `DATABASE_URL must be d1:<binding> on Cloudflare Workers, e.g. d1:DB, but is "${redactUrl(url)}". ` +
        'For another database, pass your own store adapter (see "Cloudflare Workers" in docs/server.md).',
    );
  }
  const name = url.slice('d1:'.length);
  const binding = bindings[name];
  if (!isD1(binding)) {
    throw new ConfigError(`DATABASE_URL=${url}: the Worker has no D1 database bound as "${name}". Add it to d1_databases in your Wrangler file.`);
  }
  const opened = await openD1Adapter(binding).catch((e: unknown) => e as Error);
  if (opened instanceof Error) throw new ConfigError(`DATABASE_URL: could not use "${url}": ${opened.message}`);
  return opened;
}

const runtimeOf = (bindings: WorkerBindings): Runtime => ({
  databaseUrls: 'DATABASE_URL=d1:<the binding of a D1 database>',
  openStore: (url) => openStore(url, bindings),
  awsKmsKeyService: () => {
    throw new ConfigError('MADAUTH_KEY_SERVICE=aws-kms is not available on Cloudflare Workers: use vault-transit, or local with MADAUTH_SIGNING_KEY as a secret of the Worker.');
  },
  awsIamSigner: () => {
    throw new ConfigError(
      'WEBHOOK_AUTH=aws-iam is not available on Cloudflare Workers, which have no AWS role: remove it, and let the receiver check the v1a signature or WEBHOOK_SECRET.',
    );
  },
});

/**
 * Creates the madAuth server as a Cloudflare Worker. It reads its configuration from the Worker's variables, secrets
 * and bindings on the first request. Pass `store` to use your own store adapter, and `env` to load settings from
 * elsewhere, e.g. from the Secrets Store.
 */
export function createWorker(options: WorkerOptions = {}): MadauthWorker {
  const start = async (bindings: WorkerBindings): Promise<Hono> => {
    const env = options.env ? await options.env(bindings) : settingsOf(bindings);
    const store = typeof options.store === 'function' ? await options.store(bindings) : options.store;
    const config = await readConfig(runtimeOf(bindings), env, { store });
    await announceSetupOf(config);
    return createApp({ ...config, clientIpHeader: config.clientIpHeader ?? CLIENT_IP_HEADER });
  };

  let ready: Hono | undefined;
  let starting: { app: Promise<Hono>; since: number } | undefined;

  /** The instance's app, started once for all its requests; again after a start that failed or never ended. */
  const started = async (bindings: WorkerBindings, ctx: WorkerContext): Promise<Hono> => {
    if (ready) return ready;
    if (!starting || Date.now() - starting.since > START_TIMEOUT_MS) {
      const attempt = { app: start(bindings), since: Date.now() };
      starting = attempt;
      const settled = attempt.app.then(
        (app) => void (ready = app),
        () => void (starting === attempt && (starting = undefined)),
      );
      // Other requests wait for this start, so it goes on when the browser of this one is gone.
      ctx.waitUntil(settled);
    }
    return starting.app;
  };

  return {
    async fetch(request, env, ctx) {
      const app = await started(env as WorkerBindings, ctx);
      const response = Promise.resolve(app.fetch(request));
      // A Worker stops when the browser is gone. Finish anyway: the store and the webhook stay in step, and other
      // requests may wait for what this one is loading (e.g. a provider's keys).
      ctx.waitUntil(response);
      return response;
    },
  };
}

const worker: MadauthWorker = createWorker();

/** The Worker configured only by its variables, secrets and bindings: `export { default } from '@madauth/server/cloudflare'`. */
export default worker;

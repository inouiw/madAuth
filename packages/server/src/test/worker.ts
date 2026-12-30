import { fileURLToPath } from 'node:url';
import { createTestHarness } from 'wrangler';
import type { D1DatabaseLike } from '../store/d1.js';

/** The compatibility date the tests run with: the one of the example in deploy/cloudflare. */
const COMPATIBILITY_DATE = '2026-12-01';

/**
 * Runs the Worker entry (or another module of `src/`, `main`) in workerd, Cloudflare's runtime, as `wrangler dev` does:
 * bundled by wrangler, with these variables and an empty D1 database per name in `databases`. Needs no Cloudflare account.
 */
export async function startWorker({ main = 'entry/cloudflare.ts', vars = {}, databases = [] }: { main?: string; vars?: Record<string, string>; databases?: string[] }) {
  process.env.WRANGLER_SEND_METRICS = 'false';
  const server = createTestHarness({
    workers: [
      {
        config: {
          name: 'madauth-test',
          main: fileURLToPath(new URL(`../${main}`, import.meta.url)),
          compatibility_date: COMPATIBILITY_DATE,
          vars,
          d1_databases: databases.map((name) => ({ binding: name, database_name: name.toLowerCase(), database_id: name.toLowerCase() })),
        },
      },
    ],
  });
  await server.listen();
  return {
    /** A request to the Worker; `path` may be a URL, whose host the Worker sees. */
    request: async (path: string | URL, init?: RequestInit): Promise<Response> => (await server.fetch(String(path), init as never)) as unknown as Response,
    /** The D1 database bound as `name`, to use from the test. */
    database: async (name: string): Promise<D1DatabaseLike> => (await server.getWorker().getEnv())[name] as D1DatabaseLike,
    /** What the Worker logged so far. */
    logs: () => server.getLogs().map((log) => log.message),
    stop: () => server.close(),
  };
}

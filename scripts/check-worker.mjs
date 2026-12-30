// Bundles the example Worker (deploy/cloudflare) with the built @madauth/server as `wrangler deploy` does, without
// uploading it (no Cloudflare account needed), and fails if the bundle has a package that only another host needs.
// Run it after `npm run build`: npm run check:worker
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const FOREIGN = /node_modules\/(pg|pg-[\w-]+|mysql2|@aws-sdk|@smithy|@azure|@hono\/node-server)\//;

const outdir = mkdtempSync(join(tmpdir(), 'madauth-worker-'));
try {
  execFileSync(join(root, 'node_modules/.bin/wrangler'), ['deploy', '--dry-run', '--metafile', '--outdir', outdir], {
    cwd: join(root, 'deploy/cloudflare'),
    stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, WRANGLER_SEND_METRICS: 'false', WRANGLER_HIDE_BANNER: 'true' },
  });
  const { inputs, outputs } = JSON.parse(readFileSync(join(outdir, 'bundle-meta.json'), 'utf8'));
  const bundled = [...Object.keys(inputs), ...Object.values(outputs).flatMap((output) => Object.keys(output.inputs))];
  const foreign = [...new Set(bundled.flatMap((path) => FOREIGN.exec(path)?.[1] ?? []))];
  if (!bundled.some((path) => path.includes('entry/cloudflare.js'))) throw new Error('The bundle does not contain @madauth/server/cloudflare.');
  if (foreign.length) throw new Error(`The Worker's bundle contains ${foreign.join(', ')}: something the Cloudflare entry imports leads there.`);
  console.log('The Worker bundles, without the drivers and SDKs of other hosts.');
} finally {
  rmSync(outdir, { recursive: true, force: true });
}

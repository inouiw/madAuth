// Runs the OpenID Foundation's conformance suite against the built madAuth server, everything in Docker on this
// computer: npm run build -w packages/server && npm run conformance. See docs/conformance.md.
// Fails when a result differs from expected.json.
//   --out <dir>     also writes the results there: results.md, the table of docs/conformance.md, and conformance.json with the suite's logs
//   --only <text>   only the test modules whose name contains <text>
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';

const { values: options } = parseArgs({ options: { out: { type: 'string' }, only: { type: 'string' } } });

const SUITE_VERSION = 'release-v5.3.6';
const IMAGES = {
  mongo: 'mongo:6.0.13',
  server: `registry.gitlab.com/openid/conformance-suite:${SUITE_VERSION}`,
  nginx: `registry.gitlab.com/openid/conformance-suite/nginx:${SUITE_VERSION}`,
  op: 'node:24-alpine',
};
const NAME = 'madauth-conformance';
// Names on the Docker network only. The suite's own name is what its images are built for; public DNS has it as 127.0.0.1.
const SUITE_HOST = 'localhost.emobix.co.uk';
const OP_HOST = 'op.madauth.test';
const ISSUER = `https://${OP_HOST}`;
const ALIAS = 'madauth';
const REDIRECT_URI = `https://${SUITE_HOST}:8443/test/a/${ALIAS}/callback`;
const MODULE_TIMEOUT_MS = 150_000;

const expected = JSON.parse(readFileSync(new URL('expected.json', import.meta.url), 'utf8'));
const root = fileURLToPath(new URL('../..', import.meta.url));
const here = fileURLToPath(new URL('.', import.meta.url));
const dist = join(root, 'packages/server/dist');

const exec = promisify(execFile);
const run = async (command, ...args) => (await exec(command, args, { maxBuffer: 1 << 28 })).stdout.trim();
const docker = (...args) => run('docker', ...args);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Asks `attempt` until it resolves to something, for at most `seconds`. */
const until = async (what, seconds, attempt) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(500)) {
    const result = await attempt().catch(() => null);
    if (result) return result;
  }
  throw new Error(`Gave up waiting for ${what} after ${seconds} s.`);
};

// --- The containers ---

const removeStack = async () => {
  await Promise.all(['op', 'nginx', 'server', 'mongo'].map((part) => docker('rm', '--force', '--volumes', `${NAME}-${part}`).catch(() => {})));
  await docker('network', 'rm', NAME).catch(() => {});
};

/** Takes the network, whose name can exist once: while it does, no second run starts, or cleans up after this one. */
const claimNetwork = () =>
  docker('network', 'create', NAME).catch((e) => {
    if (!/already exists/.test(e.stderr)) throw e;
    throw new Error(`The Docker network ${NAME} exists: another run is going on, or one was killed. If so, clean up: docker rm -fv $(docker ps -aq --filter name=^${NAME}-); docker network rm ${NAME}`);
  });

const startSuite = async () => {
  const start = (part, ...args) => docker('run', '--detach', '--name', `${NAME}-${part}`, '--network', NAME, ...args, IMAGES[part]);
  await start('mongo', '--network-alias', 'mongodb', '--tmpfs', '/data/db');
  // The `dev` profile has no login. It is reachable from this computer alone, on a free port.
  const env = { BASE_URL: `https://${SUITE_HOST}:8443`, BASE_MTLS_URL: `https://${SUITE_HOST}:8444`, MONGODB_HOST: 'mongodb', SPRING_PROFILES_ACTIVE: 'dev' };
  const unused = Object.fromEntries(['GOOGLE', 'GITLAB'].flatMap((id) => [[`OIDC_${id}_CLIENTID`, 'unused'], [`OIDC_${id}_SECRET`, 'unused']]));
  await start('server', '--network-alias', 'server', ...Object.entries({ ...env, ...unused }).flatMap(([key, value]) => ['--env', `${key}=${value}`]));
  await start('nginx', '--network-alias', SUITE_HOST, '--publish', '127.0.0.1::8443');
  return Number((await docker('port', `${NAME}-nginx`, '8443')).split(':').at(-1));
};

/** madAuth with its front (op.mjs). The files are copied, not mounted, so it works wherever Docker runs. Resolves to its user and clients. */
const startOp = async () => {
  const dir = mkdtempSync(join(tmpdir(), `${NAME}-`));
  try {
    await run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', `/CN=${OP_HOST}`, '-addext', `subjectAltName=DNS:${OP_HOST}`, '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem'));
    const keys = await Promise.all([[], ['--rs256'], ['--ed25519']].map((flags) => run(process.execPath, join(dist, 'bin.js'), 'generate-key', ...flags)));
    const env = { ISSUER, REDIRECT_URI, SIGNING_KEYS: `{"keys":[${keys.join(',')}]}` };
    await docker('create', '--name', `${NAME}-op`, '--network', NAME, '--network-alias', OP_HOST, '--workdir', '/app', ...Object.entries(env).flatMap(([key, value]) => ['--env', `${key}=${value}`]), IMAGES.op, 'node', 'op.mjs');
    for (const file of [join(dist, 'standalone/main.mjs'), join(here, 'op.mjs'), join(dir, 'key.pem'), join(dir, 'cert.pem')]) await docker('cp', file, `${NAME}-op:/app/`);
    await docker('start', `${NAME}-op`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const config = until('madAuth', 30, () => docker('exec', `${NAME}-op`, 'cat', '/tmp/config.json'));
  return JSON.parse(
    await config.catch(async (e) => {
      const { stdout, stderr } = await exec('docker', ['logs', '--tail', '30', `${NAME}-op`]);
      throw new Error(`${e.message}\n${stdout}${stderr}`);
    }),
  );
};

// --- The suite's REST API ---

/** The API behind `port` on this computer. Its certificate is self-signed: unchecked, for this address only. */
const suiteApi = (port) => (method, path, query = {}, data) =>
  new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, method, path: `/api/${path}?${new URLSearchParams(query)}`, headers: { 'content-type': 'application/json' }, rejectUnauthorized: false }, async (res) => {
      const text = Buffer.concat(await Array.fromAsync(res)).toString();
      if (res.statusCode >= 300) return reject(new Error(`${method} ${path}: ${res.statusCode} ${text.slice(0, 300)}`));
      resolve(JSON.parse(text));
    });
    req.on('error', reject).end(data && JSON.stringify(data));
  });

/** The test configuration, with the steps of the suite's scripted browser. */
const suiteConfig = ({ user, ...clients }) => {
  const authorize = `${ISSUER}/auth/oidc/authorize*`;
  // The page counts as the screenshot the test asks for, if it asks for one.
  const page = (id, text, placeholder) => ['wait', 'xpath', id, 10, text, placeholder];
  const signIn = {
    task: 'Sign in',
    match: `${ISSUER}/?madauth_return=*`,
    optional: true,
    commands: [page('//*[@id="title"]', 'Sign in', 'update-image-placeholder-optional'), ['text', 'id', 'email', user.email], ['text', 'id', 'password', user.password], ['click', 'id', 'submit']],
  };
  const callback = { task: 'Back at the application', match: `https://${SUITE_HOST}:8443/test/*`, commands: [['wait', 'id', 'submission_complete', 10]] };
  const refused = { task: 'The error page', match: authorize, commands: [page('//*', '(?s).*This sign-in request is not valid: redirect_uri.*', 'update-image-placeholder')] };
  const errorPage = { browser: [{ match: authorize, tasks: [refused] }] };
  return {
    alias: ALIAS,
    description: 'madAuth, locally',
    server: { discoveryUrl: `${ISSUER}/.well-known/openid-configuration` },
    ...clients,
    browser: [{ match: authorize, tasks: [signIn, callback] }],
    override: { 'oidcc-ensure-registered-redirect-uri': errorPage, 'oidcc-ensure-request-object-with-redirect-uri': errorPage },
  };
};

/** Runs one module; resolves to its result and the findings behind it. */
const runModule = async (api, planId, { testModule, variant }) => {
  const { id } = await api('POST', 'runner', { test: testModule, plan: planId, variant: JSON.stringify(variant ?? {}) });
  const info = await until(testModule, MODULE_TIMEOUT_MS / 1000, async () => {
    const now = await api('GET', `info/${id}`);
    return ['FINISHED', 'INTERRUPTED'].includes(now.status) ? now : null;
  }).catch(() => api('GET', `info/${id}`));
  const log = await api('GET', `log/${id}`);
  const findings = log.filter((entry) => ['FAILURE', 'WARNING', 'REVIEW', 'SKIPPED'].includes(entry.result)).map((entry) => ({ result: entry.result, check: entry.src, message: entry.msg, requirements: entry.requirements ?? [] }));
  // A failure that ends a module interrupts it. One that is neither finished nor interrupted hung.
  const ended = ['FINISHED', 'INTERRUPTED'].includes(info.status);
  return { module: testModule, result: ended ? (info.result ?? info.status) : `HUNG (${info.status})`, findings, log };
};

const runPlan = async (api, id, title, planName, variant, config) => {
  const plan = await api('POST', 'plan', { planName, variant: JSON.stringify(variant) }, config);
  const modules = plan.modules.filter(({ testModule }) => testModule.includes(options.only ?? ''));
  if (!modules.length) return { id, title, planName, variant, results: [] };
  console.log(`\n${title}: ${planName}, ${modules.length} ${modules.length === 1 ? 'module' : 'modules'}`);
  const results = [];
  for (const module of modules) {
    const result = await runModule(api, plan.id, module);
    results.push(result);
    console.log(`  ${result.result.padEnd(8)} ${result.module}`);
    for (const { result: level, check, message } of result.findings) console.log(`           ${level}: ${check}: ${message}`);
  }
  const counts = Object.entries(Object.groupBy(results, ({ result }) => result)).map(([result, list]) => `${list.length} ${result}`);
  console.log(`  ${counts.join(', ')}`);
  return { id, title, planName, variant, results };
};

// --- The results ---

/** Where a plan's results differ from expected.json, including modules on one side only. */
const differences = ({ id, title, results }) => {
  const wanted = new Map(Object.entries(expected[id]).flatMap(([result, modules]) => modules.filter((module) => module.includes(options.only ?? '')).map((module) => [module, result])));
  const got = new Map(results.map(({ module, result }) => [module, result]));
  return [...new Set([...wanted.keys(), ...got.keys()])]
    .filter((module) => wanted.get(module) !== got.get(module))
    .map((module) => `  ${title}: ${module}: ${got.get(module) ?? 'not run'}, expected ${wanted.get(module) ?? 'no such module'}`);
};

/** The results as the tables of docs/conformance.md, without their notes. */
const markdown = (plans) => plans.map(({ title, planName, results }) => [`### ${title}`, '', `\`${planName}\``, '', '| Module | Result |', '| --- | --- |', ...results.map(({ module, result }) => `| \`${module}\` | ${result} |`), ''].join('\n')).join('\n');

// --- The run ---

if (!existsSync(join(dist, 'standalone/main.mjs'))) throw new Error('Build the server first: npm run build -w packages/server');
await claimNetwork();
// Ctrl-C comes twice under npm, which passes it on: the first one cleans up, the others wait for that.
let stopping = false;
process.on('SIGINT', () => {
  if (stopping) return;
  stopping = true;
  void removeStack().finally(() => process.exit(130));
});

try {
  console.log(`Starting the conformance suite ${SUITE_VERSION} (the first time, Docker downloads about 750 MB of images) …`);
  const api = suiteApi(await startSuite());
  const [{ version }, op] = await Promise.all([until('the suite', 180, () => api('GET', 'server')), startOp()]);
  console.log(`The suite is up, version ${version}.`);
  const config = suiteConfig(op);
  const basicVariant = { server_metadata: 'discovery', client_registration: 'static_client' };
  const plans = [
    await runPlan(api, 'config', 'Config OP', 'oidcc-config-certification-test-plan', {}, config),
    await runPlan(api, 'basic', 'Basic OP, as the suite sends it', 'oidcc-basic-certification-test-plan', basicVariant, config),
  ];
  await docker('exec', `${NAME}-op`, 'touch', '/tmp/add-pkce');
  plans.push(await runPlan(api, 'basic-with-pkce', 'Basic OP, with PKCE added on the way', 'oidcc-basic-certification-test-plan', basicVariant, config));

  if (options.out) {
    mkdirSync(options.out, { recursive: true });
    writeFileSync(join(options.out, 'conformance.json'), JSON.stringify({ suite: version, date: new Date().toISOString(), plans }, null, 2));
    writeFileSync(join(options.out, 'results.md'), markdown(plans));
  }

  if (plans.every(({ results }) => !results.length)) throw new Error(`No module's name contains "${options.only ?? ''}": nothing ran.`);
  const different = plans.flatMap(differences);
  console.log(different.length ? `\nDifferent from scripts/conformance/expected.json:\n${different.join('\n')}` : '\nAll results are as expected (scripts/conformance/expected.json).');
  if (different.length) process.exitCode = 1;
} finally {
  await removeStack();
}

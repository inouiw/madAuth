// Runs inside a container of run.mjs, on the conformance suite's Docker network: the built madAuth server, and in
// front of it what an app brings to madAuth: https on the issuer's origin and a login page. It signs up a test user,
// who becomes the admin, and registers the suite's applications through the admin API, as an admin would.
// Everything lives in memory and in this container; nothing here is meant for anything but the tests.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, request } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';

const { ISSUER, REDIRECT_URI, SIGNING_KEYS } = process.env;
const MADAUTH = { host: '127.0.0.1', port: 8787 };
const WEBHOOK_PORT = 8790;
const AUTHORIZE = '/auth/oidc/authorize';
/** While this file exists, the front adds PKCE to requests that have none: see "PKCE" in docs/conformance.md. */
const ADD_PKCE_FILE = '/tmp/add-pkce';
// The example pair of RFC 7636, appendix B.
const PKCE = { verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' };
const user = { email: 'conformance@example.com', password: randomBytes(18).toString('base64url'), name: 'Connie Formance' };

const readBody = async (stream) => Buffer.concat(await Array.fromAsync(stream));

/** Sends a request to madAuth; resolves to its response, whose body is still to be read. */
const toMadauth = (method, path, headers, body) =>
  new Promise((resolve, reject) => {
    const { 'transfer-encoding': _, ...rest } = headers;
    request({ ...MADAUTH, method, path, headers: { ...rest, 'content-length': body.length } }, resolve).on('error', reject).end(body);
  });

/** Posts JSON to madAuth as the app's page does; resolves to the status, the JSON and the cookies it set. */
const post = async (path, data, cookies = []) => {
  const headers = { 'content-type': 'application/json', origin: ISSUER, host: new URL(ISSUER).host, cookie: cookies.join('; ') };
  const response = await toMadauth('POST', path, headers, Buffer.from(JSON.stringify(data)));
  const json = JSON.parse((await readBody(response)).toString() || '{}');
  return { status: response.statusCode, json, setCookies: response.headers['set-cookie'] ?? [] };
};

// --- The front ---

const isForm = (headers) => (headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded');

/** The parameters of an authorization or a code's token request, with PKCE if they have none; null: leave it alone. */
const withPkce = (path, params) => {
  if (path === AUTHORIZE && !params.has('code_challenge')) return new URLSearchParams([...params, ['code_challenge', PKCE.challenge], ['code_challenge_method', 'S256']]);
  if (path === '/auth/oidc/token' && params.get('grant_type') === 'authorization_code' && !params.has('code_verifier')) return new URLSearchParams([...params, ['code_verifier', PKCE.verifier]]);
  return null;
};

/** The request as madAuth gets it: unchanged, or with PKCE added. */
const forwarded = (req, url, body) => {
  const unchanged = { path: req.url, body };
  if (!existsSync(ADD_PKCE_FILE)) return unchanged;
  if (req.method === 'POST') {
    const params = isForm(req.headers) ? withPkce(url.pathname, new URLSearchParams(body.toString())) : null;
    return params ? { path: req.url, body: Buffer.from(params.toString()) } : unchanged;
  }
  const params = url.pathname === AUTHORIZE ? withPkce(url.pathname, url.searchParams) : null;
  return params ? { path: `${url.pathname}?${params}`, body } : unchanged;
};

const escapeHtml = (text) => text.replace(/[&<>"]/g, (char) => `&#${char.charCodeAt(0)};`);

// A plain form, since the suite's scripted browser (HtmlUnit) can't run madAuth's dialog: the sign-in goes to the
// same endpoint as the dialog's.
const loginPage = (returnTo) => `<!doctype html><title>Sign in</title><h1 id="title">Sign in</h1>
<form method="post" action="/login"><input type="hidden" name="return" value="${escapeHtml(returnTo)}">
<input id="email" name="email"><input id="password" name="password" type="password"><button id="submit">Sign in</button></form>`;

const front = async (req, res) => {
  const url = new URL(req.url, ISSUER);
  const body = await readBody(req);
  if (url.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html' }).end(loginPage(url.searchParams.get('madauth_return') ?? ''));
  if (url.pathname === '/login' && req.method === 'POST') {
    const form = new URLSearchParams(body.toString());
    const signedIn = await post('/auth/password/signin', { email: form.get('email'), password: form.get('password') });
    const returnTo = form.get('return');
    if (signedIn.status !== 200 || !returnTo.startsWith(`${ISSUER}${AUTHORIZE}?`)) return res.writeHead(400).end('The sign-in failed.');
    return res.writeHead(303, { location: returnTo, 'set-cookie': signedIn.setCookies }).end();
  }
  const { path, body: sent } = forwarded(req, url, body);
  const response = await toMadauth(req.method, path, req.headers, sent);
  res.writeHead(response.statusCode, response.headers);
  response.pipe(res);
};

// --- Setup ---

const expectOk = (step, { status, json, ...rest }) => {
  if (status >= 300) throw new Error(`${step}: ${status} ${JSON.stringify(json)}`);
  return { json, ...rest };
};

const madauthIsUp = async () => {
  for (let i = 0; i < 100; i++) {
    const response = await toMadauth('GET', '/health', {}, Buffer.alloc(0)).catch(() => null);
    if (response?.statusCode === 200) return response.resume();
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('madAuth did not start.');
};

const mail = Promise.withResolvers();
createHttpServer(async (req, res) => {
  const call = JSON.parse((await readBody(req)).toString());
  if (call.type === 'email.send_verification') mail.resolve(call.data);
  res.writeHead(200, { 'content-type': 'application/json' }).end('{}');
}).listen(WEBHOOK_PORT, '127.0.0.1');

spawn(process.execPath, ['/app/main.mjs'], {
  stdio: 'inherit',
  env: {
    ...process.env,
    PORT: String(MADAUTH.port),
    MADAUTH_ISSUER: ISSUER,
    MADAUTH_KEY_SERVICE: 'local',
    MADAUTH_SIGNING_KEY: SIGNING_KEYS,
    ALLOWED_ORIGINS: ISSUER,
    DATABASE_URL: 'sqlite:/tmp/madauth.db',
    INITIAL_ADMIN_EMAIL: user.email,
    WEBHOOK_URL: `http://127.0.0.1:${WEBHOOK_PORT}/webhook`,
    WEBHOOK_EVENTS: 'email.send_verification,email.send_password_reset',
  },
}).on('exit', (code) => process.exit(code ?? 1));
await madauthIsUp();

expectOk('sign-up', await post('/auth/password/signup', { ...user, redirectTo: `${ISSUER}/` }));
const { code } = await mail.promise;
const session = expectOk('confirmation', await post('/auth/email/verify', { email: user.email, code })).setCookies.map((cookie) => cookie.split(';')[0]);
const addClient = async (name, idTokenAlg) => {
  const { json } = expectOk(`client ${name}`, await post('/auth/admin/clients/add', { name, redirectUris: [REDIRECT_URI], idTokenAlg }, session));
  return { client_id: json.client.id, client_secret: json.clientSecret };
};
// RS256, OpenID Connect's default, for the client most tests use; ES256, madAuth's default, for the others.
const config = {
  user,
  client: await addClient('Conformance suite', 'RS256'),
  client2: await addClient('Conformance suite, second client', 'ES256'),
  client_secret_post: await addClient('Conformance suite, client_secret_post', 'ES256'),
};

createHttpsServer({ key: readFileSync('/app/key.pem'), cert: readFileSync('/app/cert.pem') }, (req, res) => {
  front(req, res).catch((e) => {
    console.error(e);
    res.writeHead(502).end();
  });
}).listen(443, () => {
  // run.mjs waits for this file: whole once it is there.
  writeFileSync('/tmp/config.json.part', JSON.stringify(config));
  renameSync('/tmp/config.json.part', '/tmp/config.json');
});

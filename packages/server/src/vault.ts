// The HTTP API of HashiCorp Vault and of OpenBao, its open-source fork, as far as vault-transit.ts needs it: calls with
// a token that is kept valid. Only `fetch`, no SDK, so it also runs on Cloudflare Workers.

/** How madAuth proves to Vault who it is. */
export type VaultAuth =
  /** A token (VAULT_TOKEN), which madAuth renews while it is used. */
  | { token: string }
  /** A file with a token that something else keeps valid, e.g. Vault Agent (VAULT_TOKEN_FILE). */
  | { tokenFile: string }
  /** The Kubernetes auth method: the pod's service account token for a Vault token (VAULT_KUBERNETES_ROLE). */
  | { kubernetesRole: string; mount: string };

export interface VaultSettings {
  /** The address, without a slash at its end, e.g. `https://vault.example.com:8200`. */
  address: string;
  namespace?: string;
  auth: VaultAuth;
}

/** What Vault answered (`data`, or `auth` of a login), or why there is nothing; `status` is missing when it was not reached. */
export type VaultAnswer = { body: VaultBody } | VaultProblem;
export interface VaultProblem {
  problem: string;
  status?: number;
}
interface VaultBody {
  data?: Record<string, unknown>;
  auth?: { client_token?: string; lease_duration?: number };
  errors?: string[];
}

export interface Vault {
  /** Calls `path` (below `/v1/`), with POST when there is a `payload`. */
  call(path: string, payload?: Record<string, unknown>): Promise<VaultAnswer>;
}

/** What the client needs from where it runs. */
export interface VaultIo {
  fetch: typeof fetch;
  readTextFile(path: string): Promise<string>;
}

/** Where Kubernetes puts a pod's service account token. */
export const SERVICE_ACCOUNT_TOKEN_FILE = '/var/run/secrets/kubernetes.io/serviceaccount/token';

/** How long one attempt may take. A sign-in waits for it. */
const TIMEOUT_MS = 5000;
/** The answers of a Vault that may be able to answer in a moment: a standby taking over, a proxy without a server, a rate limit. */
const TRY_AGAIN = [412, 429, 502, 503, 504];
const TRY_AGAIN_AFTER_MS = 250;
/** How long to wait after a renewal failed, while the token is still valid. */
const RENEW_AGAIN_MS = 60 * 1000;

const parseBody = (text: string): VaultBody => {
  try {
    return (JSON.parse(text) ?? {}) as VaultBody;
  } catch {
    // E.g. a proxy's error page.
    return {};
  }
};

const seconds = (value: unknown): number => (typeof value === 'number' ? value : 0);

/** A token, and when to renew it: never, if Vault gave it no end. */
interface VaultToken {
  token: string;
  ttlMs: number;
  since: number;
  renewAt: number;
  expiresAt: number;
}

const tokenFor = (token: string, ttlSeconds: number, renewable = true): VaultToken => {
  const now = Date.now();
  const ttlMs = ttlSeconds * 1000;
  const endless = ttlSeconds === 0;
  return { token, ttlMs, since: now, renewAt: endless || !renewable ? Infinity : now + ttlMs / 2, expiresAt: endless ? Infinity : now + ttlMs };
};

export function createVault({ address, namespace, auth }: VaultSettings, io: VaultIo): Vault {
  const attempt = async (path: string, token: string | undefined, payload?: Record<string, unknown>): Promise<VaultAnswer & { again?: boolean }> => {
    const answer = await io
      .fetch(`${address}/v1/${path}`, {
        method: payload ? 'POST' : 'GET',
        headers: {
          // Vault Agent and Proxy can be told to refuse requests without it, against request forgery.
          'X-Vault-Request': 'true',
          ...(token ? { 'X-Vault-Token': token } : {}),
          ...(namespace ? { 'X-Vault-Namespace': namespace } : {}),
          ...(payload ? { 'Content-Type': 'application/json' } : {}),
        },
        body: payload ? JSON.stringify(payload) : undefined,
        // `fetch` would send the token along to any address a redirect names.
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      })
      .then(async (res) => ({ status: res.status, text: await res.text() }))
      .catch((e: Error) => e);
    if (answer instanceof Error) {
      const timedOut = answer.name === 'TimeoutError';
      const cause = answer.cause instanceof Error ? answer.cause.message || (answer.cause as NodeJS.ErrnoException).code : undefined;
      return { problem: timedOut ? `${address} did not answer within ${TIMEOUT_MS / 1000} seconds` : `${address} could not be reached (${cause ?? answer.message})`, again: !timedOut };
    }
    const { status, text } = answer;
    if (status >= 200 && status < 300) return { body: parseBody(text) };
    if (status >= 300 && status < 400) {
      return { status, problem: `${address} redirects, probably to the active node, which madAuth does not follow: use the address of the active node or of a load balancer in front of it` };
    }
    const why = (parseBody(text).errors ?? []).join('; ').replace(/\s+/g, ' ').trim().slice(0, 300);
    return { status, problem: `${address} answered ${status} for ${path}${why ? ` (${why})` : ''}`, again: TRY_AGAIN.includes(status) };
  };

  /** One call. Everything madAuth asks can be asked twice, so a failure that may pass is tried again, once. */
  const send = async (path: string, token: string | undefined, payload?: Record<string, unknown>): Promise<VaultAnswer> => {
    const first = await attempt(path, token, payload);
    if ('body' in first || !first.again) return first;
    await new Promise((resolve) => setTimeout(resolve, TRY_AGAIN_AFTER_MS));
    return attempt(path, token, payload);
  };

  const readFile = async (path: string): Promise<{ text: string } | VaultProblem> => {
    const text = await io.readTextFile(path).catch((e: Error) => e);
    if (text instanceof Error) return { problem: `the token file could not be read: ${text.message}` };
    return text.trim() ? { text: text.trim() } : { problem: `the token file ${path} is empty` };
  };

  /** VAULT_TOKEN: how long it lives, asked once. */
  const lookUp = async (token: string): Promise<VaultToken | VaultProblem> => {
    const answer = await send('auth/token/lookup-self', token);
    if ('problem' in answer) return { ...answer, problem: answer.status === 403 ? `VAULT_TOKEN is not accepted: ${answer.problem}` : answer.problem };
    const { ttl, renewable } = answer.body.data ?? {};
    if (seconds(ttl) > 0 && renewable !== true) {
      console.warn(`[madauth] VAULT_TOKEN can't be renewed and expires in ${Math.round(seconds(ttl) / 60)} minutes: use a periodic token. See "Vault and OpenBao" in docs/server.md.`);
    }
    return tokenFor(token, seconds(ttl), renewable === true);
  };

  const renew = async (current: VaultToken): Promise<VaultToken | VaultProblem> => {
    const answer = await send('auth/token/renew-self', current.token, {});
    if ('problem' in answer) return { ...answer, problem: `VAULT_TOKEN could not be renewed: ${answer.problem}` };
    const next = tokenFor(current.token, seconds(answer.body.auth?.lease_duration));
    // Vault renews up to the token's maximum TTL, so the times get shorter towards its end.
    if (next.ttlMs > 0 && next.ttlMs < current.ttlMs / 2) {
      console.warn(`[madauth] VAULT_TOKEN reaches its maximum TTL and expires in ${Math.round(next.ttlMs / 60_000)} minutes: use a periodic token. See "Vault and OpenBao" in docs/server.md.`);
    }
    return next;
  };

  const logIn = async (role: string, mount: string): Promise<VaultToken | VaultProblem> => {
    // Read each time: Kubernetes replaces it before it expires.
    const jwt = await readFile(SERVICE_ACCOUNT_TOKEN_FILE);
    if ('problem' in jwt) return jwt;
    const answer = await send(`auth/${mount}/login`, undefined, { role, jwt: jwt.text });
    if ('problem' in answer) return { ...answer, problem: `the login with the Kubernetes role "${role}" failed: ${answer.problem}` };
    const token = answer.body.auth?.client_token;
    return token ? tokenFor(token, seconds(answer.body.auth?.lease_duration)) : { problem: `the login with the Kubernetes role "${role}" brought no token` };
  };

  let held: VaultToken | undefined;
  let getting: Promise<VaultToken | VaultProblem> | undefined;
  /** The token for the next call; gotten, or renewed, by one call for all that wait for it. */
  const heldToken = async (get: (current: VaultToken | undefined) => Promise<VaultToken | VaultProblem>): Promise<VaultToken | VaultProblem> => {
    if (held && Date.now() < held.renewAt) return held;
    getting ??= get(held)
      .then((next) => {
        const now = Date.now();
        if (!('problem' in next)) return (held = next);
        if (!held || now >= held.expiresAt) return next;
        console.error(`[madauth] ${next.problem}. The token is valid for ${Math.round((held.expiresAt - now) / 60_000)} more minutes; trying again.`);
        return (held = { ...held, renewAt: now + RENEW_AGAIN_MS });
      })
      .finally(() => (getting = undefined));
    return getting;
  };

  const token = async (): Promise<{ token: string } | VaultProblem> => {
    if ('token' in auth) return heldToken((current) => (current ? renew(current) : lookUp(auth.token)));
    if ('kubernetesRole' in auth) return heldToken(() => logIn(auth.kubernetesRole, auth.mount));
    // Read for every call: whoever keeps the file valid may have replaced the token.
    const file = await readFile(auth.tokenFile);
    return 'problem' in file ? file : { token: file.text };
  };

  return {
    async call(path, payload) {
      const used = await token();
      if ('problem' in used) return used;
      const answer = await send(path, used.token, payload);
      // Refused: the token may have been revoked before its time, and a new login brings another. Not right after one,
      // which would make every call that the policy forbids log in again.
      const stale = 'kubernetesRole' in auth && 'status' in answer && answer.status === 403 && held?.token === used.token && Date.now() - held.since > RENEW_AGAIN_MS;
      if (!stale) return answer;
      held = undefined;
      const fresh = await token();
      return 'problem' in fresh ? fresh : send(path, fresh.token, payload);
    },
  };
}

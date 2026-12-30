// Vault in tests. `fakeVault` stands in for it behind `fetch`: the transit engine's operations madAuth uses, on keys
// held here whose versions are as old as a test needs, and the token endpoints, with the answers of the real ones
// (checked against Vault 2.2 and OpenBao 2.7). `realVault` prepares a running server, see vault-transit.test.ts.
import { createCipheriv, createDecipheriv, createHmac, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { transitKeyName, type TransitKeyKind } from '../vault-transit.js';

export const TRANSIT_TYPES: Record<TransitKeyKind, string> = {
  signing: 'ecdsa-p256',
  'signing-rsa': 'rsa-2048',
  mac: 'aes256-gcm96',
  webhook: 'ed25519',
  encryption: 'aes256-gcm96',
};

interface FakeVersion {
  madeAt: number;
  privateKey?: KeyObject;
  publicKey?: KeyObject;
  secret: Buffer;
}
interface FakeKey {
  type: string;
  versions: FakeVersion[];
  minDecryption: number;
  minEncryption: number;
}

const pairOf = (type: string) =>
  type === 'ecdsa-p256'
    ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : type === 'rsa-2048'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : type === 'ed25519'
        ? generateKeyPairSync('ed25519')
        : undefined;

const publicKeyOf = (type: string, key: KeyObject) =>
  type === 'ed25519' ? Buffer.from(key.export({ format: 'jwk' }).x!, 'base64url').toString('base64') : (key.export({ format: 'pem', type: 'spki' }) as string);

export interface FakeRequest {
  path: string;
  headers: Headers;
  body: Record<string, unknown>;
  redirect: RequestRedirect | undefined;
}

export function fakeVault() {
  const keys = new Map<string, FakeKey>();
  const requests: FakeRequest[] = [];
  /** The tokens Vault takes, with their TTL in seconds. */
  const tokens = new Map<string, { ttl: number; renewable: boolean; period?: number }>([['token-1', { ttl: 0, renewable: false }]]);
  /** What answers instead of the fake, for failures; undefined to let it answer. */
  let intercept: ((request: FakeRequest) => Response | Error | undefined) | undefined;
  let logins = 0;

  const answer = (status: number, body: object) => new Response(JSON.stringify(body), { status });
  const refuse = (status: number, error: string) => answer(status, { errors: [error] });

  const transit = (operation: string, name: string, body: Record<string, unknown>): Response => {
    const key = keys.get(name);
    if (operation === 'keys') {
      if (!key) return answer(404, { errors: [] });
      const versions = key.versions.flatMap((v, i): [string, unknown][] =>
        i + 1 < key.minDecryption
          ? []
          : [[String(i + 1), v.publicKey ? { creation_time: new Date(v.madeAt).toISOString(), public_key: publicKeyOf(key.type, v.publicKey) } : Math.floor(v.madeAt / 1000)]],
      );
      return answer(200, {
        data: { type: key.type, derived: false, latest_version: key.versions.length, min_decryption_version: key.minDecryption, min_encryption_version: key.minEncryption, keys: Object.fromEntries(versions) },
      });
    }
    if (!key) return refuse(400, 'encryption key not found');
    const version = Number(body.key_version ?? key.versions.length);
    const used = version >= key.minDecryption ? key.versions[version - 1] : undefined;
    const bytes = (field: string) => Buffer.from(String(body[field] ?? ''), 'base64');
    if (operation === 'decrypt') {
      const [, v = '', data = ''] = String(body.ciphertext).split(':');
      const made = Number(v.slice(1));
      if (made > key.versions.length) return refuse(400, 'invalid ciphertext: version is too new');
      if (made < key.minDecryption) return refuse(400, 'ciphertext or signature version is disallowed by policy (too old)');
      const blob = Buffer.from(data, 'base64');
      const decipher = createDecipheriv('aes-256-gcm', key.versions[made - 1]!.secret, blob.subarray(0, 12));
      decipher.setAAD(bytes('associated_data'));
      decipher.setAuthTag(blob.subarray(12, 28));
      try {
        return answer(200, { data: { plaintext: Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]).toString('base64') } });
      } catch {
        return refuse(400, 'cipher: message authentication failed');
      }
    }
    if (!used) return refuse(500, '1 error occurred:\n\t* no such key version\n\n');
    if (operation === 'sign') {
      const jws = body.marshaling_algorithm === 'jws';
      const signature = sign(key.type === 'ed25519' ? null : 'sha256', bytes('input'), { key: used.privateKey!, ...(jws ? { dsaEncoding: 'ieee-p1363' as const } : {}) });
      return answer(200, { data: { signature: `vault:v${version}:${signature.toString(jws ? 'base64url' : 'base64')}` } });
    }
    if (operation === 'hmac') return answer(200, { data: { hmac: `vault:v${version}:${createHmac('sha256', used.secret).update(bytes('input')).digest('base64')}` } });
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', used.secret, iv);
    cipher.setAAD(bytes('associated_data'));
    const sealed = Buffer.concat([cipher.update(bytes('plaintext')), cipher.final()]);
    return answer(200, { data: { ciphertext: `vault:v${version}:${Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString('base64')}` } });
  };

  const fetchVault = (async (url: string, init: RequestInit = {}) => {
    const request: FakeRequest = {
      path: new URL(url).pathname.replace('/v1/', ''),
      headers: new Headers(init.headers),
      body: init.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {},
      redirect: init.redirect,
    };
    requests.push(request);
    const instead = intercept?.(request);
    if (instead instanceof Error) throw instead;
    if (instead) return instead;
    if (/^auth\/[^/]+\/login$/.test(request.path)) {
      const token = `login-${++logins}`;
      tokens.set(token, { ttl: 3600, renewable: true });
      return answer(200, { auth: { client_token: token, lease_duration: 3600 } });
    }
    const token = tokens.get(request.headers.get('x-vault-token') ?? '');
    if (!token) return refuse(403, 'permission denied');
    if (request.path === 'auth/token/lookup-self') return answer(200, { data: token });
    if (request.path === 'auth/token/renew-self') return answer(200, { auth: { lease_duration: token.period ?? token.ttl } });
    const [, operation = '', name = ''] = /^transit\/(\w+)\/([\w-]+)$/.exec(request.path) ?? [];
    return operation ? transit(operation, name, request.body) : refuse(404, 'no handler for route');
  }) as typeof fetch;

  const addVersion = (name: string, madeAt: number) => {
    const key = keys.get(name)!;
    key.versions.push({ madeAt, ...pairOf(key.type), secret: randomBytes(32) });
  };
  return {
    fetch: fetchVault,
    keys,
    requests,
    tokens,
    intercept: (by: typeof intercept) => void (intercept = by),
    /** Creates a deployment's keys, as an admin does. */
    create(deployment: string, kinds: TransitKeyKind[], madeAt: number) {
      for (const kind of kinds) {
        const name = transitKeyName(deployment, kind);
        keys.set(name, { type: TRANSIT_TYPES[kind], versions: [], minDecryption: 1, minEncryption: 0 });
        addVersion(name, madeAt);
      }
    },
    rotate: (deployment: string, kind: TransitKeyKind, madeAt: number) => addVersion(transitKeyName(deployment, kind), madeAt),
  };
}

/** The policy of the server's token, as docs/server.md has it ("Vault and OpenBao"). */
export const serverPolicy = (deployment: string, mount = 'transit') => {
  const uses = { sign: ['signing', 'signing-rsa', 'webhook'], hmac: ['mac'], encrypt: ['encryption'], decrypt: ['encryption'] } as const;
  const rule = (path: string, capability: string) => `path "${path}" { capabilities = ["${capability}"] }`;
  return [
    ...Object.keys(TRANSIT_TYPES).map((kind) => rule(`${mount}/keys/${transitKeyName(deployment, kind as TransitKeyKind)}`, 'read')),
    ...Object.entries(uses).flatMap(([operation, kinds]) => kinds.map((kind) => rule(`${mount}/${operation}/${transitKeyName(deployment, kind)}`, 'update'))),
    rule('auth/token/lookup-self', 'read'),
    rule('auth/token/renew-self', 'update'),
  ].join('\n');
};

/** An admin of a running Vault or OpenBao (its dev server's root token), who prepares a transit engine for a test. */
export function realVault(address: string, rootToken: string) {
  const call = async (method: string, path: string, body?: object): Promise<Record<string, any>> => {
    const res = await fetch(`${address}/v1/${path}`, { method, headers: { 'X-Vault-Token': rootToken }, body: body ? JSON.stringify(body) : undefined });
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`);
    return text ? (JSON.parse(text) as Record<string, any>) : {};
  };
  return {
    call,
    async create(deployment: string, mount: string, kinds: TransitKeyKind[]) {
      await call('POST', `sys/mounts/${mount}`, { type: 'transit' });
      for (const kind of kinds) {
        await call('POST', `${mount}/keys/${transitKeyName(deployment, kind)}`, { type: TRANSIT_TYPES[kind] });
      }
    },
    /** A token with the server's policy alone. */
    async serverToken(deployment: string, mount: string): Promise<string> {
      await call('POST', `sys/policies/acl/${mount}`, { policy: serverPolicy(deployment, mount) });
      const made = await call('POST', 'auth/token/create', { policies: [mount], no_default_policy: true, period: '768h' });
      return made.auth.client_token as string;
    },
    drop: (mount: string) => call('DELETE', `sys/mounts/${mount}`),
  };
}

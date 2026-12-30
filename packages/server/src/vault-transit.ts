// The Vault key service (MADAUTH_KEY_SERVICE=vault-transit): madAuth signs, hashes and encrypts with keys that never
// leave the transit engine of HashiCorp Vault or OpenBao. It finds them by name, after the deployment (its
// MADAUTH_ISSUER):
//
//   madauth-<deployment>-signing      ecdsa-p256    signs the tokens (ES256)
//   madauth-<deployment>-signing-rsa  rsa-2048      signs the ID tokens of the clients that ask for RS256; optional
//   madauth-<deployment>-mac          aes256-gcm96  hashes the codes (HMAC-SHA256)
//   madauth-<deployment>-webhook      ed25519       signs the webhook calls (v1a); optional
//   madauth-<deployment>-encryption   aes256-gcm96  encrypts the secrets
//
// A rotation is a new version of a key, which Vault makes by itself (`auto_rotate_period`) or an admin does. Which
// version signs, and which ones still verify, follows from when Vault made them (`versionsInUse`), so nothing
// has to run beside the server, and the server's token may only use the keys. See "Vault and OpenBao" in
// docs/server.md.
import { createPublicKey } from 'node:crypto';
import type { JWK } from 'jose';
import { keepKeys } from './key-refresh.js';
import type { EncryptionPurpose, KeyService } from './key-service.js';
import { RSA_SIGNING_ALG, SIGNING_ALG, publishedJwk, type SigningAlg } from './keys.js';
import type { Vault, VaultProblem } from './vault.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/**
 * How long a new version is published before it is used: backends may cache the list of signing keys for an hour, and
 * would refuse what a version signs before they know it.
 */
export const PUBLISH_MS = 2 * HOUR_MS;

/** How long an old webhook key stays published after the next one began to sign: receivers check a call within minutes. */
const RETIRE_WEBHOOK_AFTER_MS = DAY_MS;

/**
 * The types of the keys, as the transit engine names them. Every type has an HMAC key of its own beside it, made anew
 * with each version. The engine also has a type `hmac`, but doesn't tell when its versions were made, which
 * `versionsInUse` needs.
 */
const KEY_TYPES = {
  signing: 'ecdsa-p256',
  'signing-rsa': 'rsa-2048',
  mac: 'aes256-gcm96',
  webhook: 'ed25519',
  encryption: 'aes256-gcm96',
} as const;
export type TransitKeyKind = keyof typeof KEY_TYPES;

export const transitKeyName = (deployment: string, kind: TransitKeyKind) => `madauth-${deployment}-${kind}`;

/** One version of a key: when Vault made it (milliseconds since 1970), and its public key, if it has one. */
export interface KeyVersion {
  version: number;
  madeAt: number;
  publicKey?: string;
}

/**
 * The versions of a key that madAuth uses: the one that signs now first, then the others, the newest first.
 *
 * - The newest version that is `PUBLISH_MS` old signs. When none is, the oldest does: that of a new deployment, or the
 *   one that is left after a leak, when an admin took the versions before it away.
 * - A version is not used any more `retireAfterMs` after the one that follows it began to sign.
 */
export function versionsInUse<V extends KeyVersion>(versions: V[], now: number, retireAfterMs: number): V[] {
  const newestFirst = [...versions].sort((a, b) => b.version - a.version);
  const signing = newestFirst.find((v) => now - v.madeAt >= PUBLISH_MS) ?? newestFirst.at(-1);
  if (!signing) return [];
  const others = newestFirst.filter((v, i) => {
    const next = newestFirst[i - 1];
    return v !== signing && !(next && now - (next.madeAt + PUBLISH_MS) >= retireAfterMs);
  });
  return [signing, ...others];
}

/** A key as the transit engine describes it (`GET keys/<name>`). */
interface TransitKey {
  type?: string;
  derived?: boolean;
  latest_version?: number;
  min_decryption_version?: number;
  min_encryption_version?: number;
  /** By version: when it was made (seconds since 1970), or for an asymmetric key that and its public key. */
  keys?: Record<string, number | { creation_time?: string; public_key?: string }>;
}

/** The versions an admin has left usable: `min_decryption_version` and `min_encryption_version` take the older ones away. */
function usableVersions(key: TransitKey): KeyVersion[] {
  const oldest = Math.max(key.min_decryption_version ?? 1, key.min_encryption_version ?? 0);
  return Object.entries(key.keys ?? {})
    .map(([version, made]) =>
      typeof made === 'number'
        ? { version: Number(version), madeAt: made * 1000 }
        : { version: Number(version), madeAt: Date.parse(made.creation_time ?? ''), publicKey: made.public_key },
    )
    .filter(({ version, madeAt }) => version >= oldest && Number.isFinite(madeAt));
}

/** A version's public key as madAuth publishes it: Vault answers PEM, and for Ed25519 the 32 bytes in base64. */
function jwkOf(kind: TransitKeyKind, publicKey: string): Promise<JWK> {
  if (kind === 'webhook') return publishedJwk({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(publicKey, 'base64').toString('base64url') });
  return publishedJwk(createPublicKey(publicKey).export({ format: 'jwk' }) as JWK);
}

const base64 = (data: Uint8Array | string) => Buffer.from(data).toString('base64');

/**
 * A signature, hash or ciphertext as Vault answers it: `vault:v<version>:<base64>`, for ES256 as JWS has it in base64url.
 * Throws for anything else: an empty hash would equal that of every other code.
 */
function valueOf(name: 'signature' | 'hmac' | 'ciphertext', data: Record<string, unknown>): string {
  const value = data[name];
  if (typeof value === 'string' && /^vault:v\d+:[\w+/-]+=*$/.test(value)) return value;
  throw new Error(`Vault: the answer has no ${name}`);
}
const bytesOf = (value: string) => new Uint8Array(Buffer.from(value.split(':')[2]!, 'base64'));

/** The version of the key that made a stored value, `vault:v<version>:…`; null for one of another key service. */
const versionOf = (value: string): number | null => {
  const version = /^vault:v(\d+):/.exec(value)?.[1];
  return version ? Number(version) : null;
};

/** What Vault says of a value that this key and purpose didn't make, or whose version an admin took away. */
const NOT_ITS_CIPHERTEXT = /message authentication failed|invalid ciphertext|disallowed by policy/;

interface PublishedKey {
  jwk: JWK;
  version: number;
}

interface Signer {
  name: string;
  version: number;
  alg: SigningAlg;
}

interface State {
  verificationKeys: JWK[];
  /** By kid: the key and its version that sign with it, and how. */
  signers: Map<string, Signer>;
  /** The versions of the hash key, the one of now first. */
  macVersions: number[];
  /** The version that encrypts now. */
  encryptionVersion: number;
  webhookKeys: PublishedKey[];
}

export interface VaultTransitOptions {
  /** The name of the deployment in the keys' names, see `deploymentOf`. */
  deployment: string;
  /** Where the transit engine is mounted. */
  mount: string;
  /** How long an old signing key verifies after the next one began to sign: as long as the sessions it signed can be renewed. */
  retireAfterMs: number;
}

/**
 * The key service of a deployment's keys in Vault, or why there is none (e.g. the keys are missing). Reads the keys
 * when it starts and every five minutes after, keeping what it had when a read fails.
 */
export async function createVaultTransitKeyService(vault: Vault, options: VaultTransitOptions): Promise<{ keyService: KeyService } | { problem: string }> {
  const { deployment, mount, retireAfterMs } = options;
  const nameOf = (kind: TransitKeyKind) => transitKeyName(deployment, kind);

  /** A key as Vault has it; null if there is none. */
  const readKey = async (kind: TransitKeyKind): Promise<{ key: TransitKey | null } | VaultProblem> => {
    const name = nameOf(kind);
    const answer = await vault.call(`${mount}/keys/${name}`);
    if ('problem' in answer) return answer.status === 404 ? { key: null } : answer;
    const key = (answer.body.data ?? {}) as TransitKey;
    if (key.type !== KEY_TYPES[kind]) return { problem: `the key ${name} is of the type ${key.type}, but must be ${KEY_TYPES[kind]}` };
    if (key.derived) return { problem: `the key ${name} was made with derived=true, which madAuth doesn't use` };
    return usableVersions(key).length ? { key } : { problem: `the key ${name} has no version that can be used` };
  };

  const publish = async (kind: TransitKeyKind, key: TransitKey | null, retireAfter: number): Promise<PublishedKey[]> => {
    const versions = key ? versionsInUse(usableVersions(key), Date.now(), retireAfter) : [];
    return Promise.all(versions.map(async ({ version, publicKey }) => ({ version, jwk: await jwkOf(kind, publicKey ?? '') })));
  };

  /** The keys as Vault has them now, or why they can't be used. */
  const load = async (): Promise<State | string> => {
    const [signing, rsa, mac, webhook, encryption] = await Promise.all((['signing', 'signing-rsa', 'mac', 'webhook', 'encryption'] as const).map(readKey));
    for (const read of [signing, rsa, mac, webhook, encryption]) if (read && 'problem' in read) return read.problem;
    const keyOf = (read: typeof signing) => (read && 'key' in read ? read.key : null);
    const missing = ([['signing', signing], ['mac', mac], ['encryption', encryption]] as const).filter(([, read]) => !keyOf(read)).map(([kind]) => `${nameOf(kind)} (${KEY_TYPES[kind]})`);
    if (missing.length) return `the transit engine at "${mount}" lacks the ${missing.length > 1 ? 'keys' : 'key'} ${missing.join(', ')}: an admin creates them once`;

    const ec = await publish('signing', keyOf(signing), retireAfterMs);
    const rs = await publish('signing-rsa', keyOf(rsa), retireAfterMs);
    return {
      verificationKeys: [...ec, ...rs].map((key) => key.jwk),
      signers: new Map<string, Signer>([
        ...ec.map(({ jwk, version }): [string, Signer] => [jwk.kid!, { name: nameOf('signing'), version, alg: SIGNING_ALG }]),
        ...rs.map(({ jwk, version }): [string, Signer] => [jwk.kid!, { name: nameOf('signing-rsa'), version, alg: RSA_SIGNING_ALG }]),
      ]),
      // Old hash keys stay: recovery codes hashed with them may be kept for years.
      macVersions: versionsInUse(usableVersions(keyOf(mac)!), Date.now(), Infinity).map((v) => v.version),
      encryptionVersion: keyOf(encryption)!.latest_version ?? 1,
      webhookKeys: await publish('webhook', keyOf(webhook), RETIRE_WEBHOOK_AFTER_MS),
    };
  };

  const first = await load();
  if (typeof first === 'string') return { problem: first };
  const keys = keepKeys('keys in Vault', first, load);

  /** An operation with a key. When Vault refuses it, the version may just have been taken away: read the keys again soon. */
  const use = async (operation: string, name: string, payload: Record<string, unknown>): Promise<{ data: Record<string, unknown> } | VaultProblem> => {
    const answer = await vault.call(`${mount}/${operation}/${name}`, payload);
    if ('body' in answer) return { data: answer.body.data ?? {} };
    if (answer.status === 400 || answer.status === 500) keys.readSoon();
    return answer;
  };
  /** The same, for the operations whose failure is an exception in {@link KeyService}. */
  const must = async (operation: string, name: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const used = await use(operation, name, payload);
    if ('problem' in used) throw new Error(`Vault: ${used.problem}`);
    return used.data;
  };
  const mac = async (version: number, data: Uint8Array) =>
    bytesOf(valueOf('hmac', await must('hmac', nameOf('mac'), { input: base64(data), algorithm: 'sha2-256', key_version: version })));
  /** What binds a value to its deployment and purpose: it opens for no other. */
  const associatedData = (purpose: EncryptionPurpose) => base64(`madauth ${deployment} ${purpose}`);

  const keyService: KeyService = {
    verificationKeys: async () => (await keys.current()).verificationKeys,
    async sign(kid, data) {
      const signer = (await keys.current()).signers.get(kid);
      if (!signer) throw new Error(`No signing key in Vault has the kid ${kid}.`);
      const how = signer.alg === RSA_SIGNING_ALG ? { signature_algorithm: 'pkcs1v15' } : { marshaling_algorithm: 'jws' };
      return bytesOf(valueOf('signature', await must('sign', signer.name, { input: base64(data), hash_algorithm: 'sha2-256', key_version: signer.version, ...how })));
    },
    mac: async (data) => mac((await keys.current()).macVersions[0]!, data),
    macs: async (data) => Promise.all((await keys.current()).macVersions.map((version) => mac(version, data))),
    encrypt: async (purpose, plaintext) =>
      valueOf('ciphertext', await must('encrypt', nameOf('encryption'), { plaintext: base64(plaintext), associated_data: associatedData(purpose) })),
    async decrypt(purpose, value) {
      // A clean cut: what another key service stored can't be read here.
      const version = versionOf(value);
      if (version === null) return null;
      const used = await use('decrypt', nameOf('encryption'), { ciphertext: value, associated_data: associatedData(purpose) });
      if ('data' in used) {
        const { plaintext } = used.data;
        if (typeof plaintext !== 'string') throw new Error('Vault: the answer has no plaintext');
        return { plaintext: new Uint8Array(Buffer.from(plaintext, 'base64')), current: version >= (await keys.current()).encryptionVersion };
      }
      if (used.status === 400 && NOT_ITS_CIPHERTEXT.test(used.problem)) return null;
      throw new Error(`Vault: ${used.problem}`);
    },
    webhookKeys: async () => (await keys.current()).webhookKeys.map((key) => key.jwk),
    async signWebhook(data) {
      const [signing] = (await keys.current()).webhookKeys;
      if (!signing) return { problem: `Vault has no key ${nameOf('webhook')}` };
      const used = await use('sign', nameOf('webhook'), { input: base64(data), key_version: signing.version });
      return 'problem' in used ? { problem: `Vault: ${used.problem}` } : { signature: bytesOf(valueOf('signature', used.data)) };
    },
  };
  return { keyService };
}

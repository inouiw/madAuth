import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { schemaV1 } from '../test/schema-v1.js';
import { startWorker } from '../test/worker.js';
import { storeAdapterContract } from '../testing.js';
import { openD1Adapter, type D1DatabaseLike } from './d1.js';
import { madauthSchema } from './schema.js';
import { createTablesSql } from './sql.js';

// A local D1 in workerd, through the binding a Worker gets.
const DATABASES = ['CONTRACT', 'RACE', 'OLD', 'OLD_RACE', 'BROKEN', 'NEWER', 'UNVERSIONED', 'EMPTIED', 'NAMES'];
let worker: Awaited<ReturnType<typeof startWorker>>;
beforeAll(async () => {
  worker = await startWorker({ databases: DATABASES });
}, 60_000);
afterAll(() => worker?.stop());

// P4: the built-in adapter is checked with the same contract as a custom one.
storeAdapterContract({ describe, it, expect }, async () => openD1Adapter(await worker.database('CONTRACT')));

const run = (db: D1DatabaseLike, sql: string) =>
  db.batch(
    sql
      .split(';')
      .filter((statement) => statement.trim())
      .map((statement) => db.prepare(statement)),
  );
const all = async (db: D1DatabaseLike, sql: string) => (await db.prepare(sql).all()).results;
const versions = (db: D1DatabaseLike) => all(db, 'SELECT version FROM madauth_schema');
const tables = async (db: D1DatabaseLike) =>
  ((await all(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'madauth%' ORDER BY name")) as { name: string }[]).map((table) => table.name);

/** The tables of schema version 1 with a user, as an old madAuth left them. */
async function oldDatabase(name: string): Promise<D1DatabaseLike> {
  const db = await worker.database(name);
  await run(
    db,
    `${createTablesSql('sqlite', schemaV1)}
     INSERT INTO madauth_user VALUES ('usr_1', 'Ada@example.com', 'ada@example.com', 1, 'Ada', 0, 0, 1);
     CREATE TABLE madauth_schema (version INTEGER NOT NULL);
     INSERT INTO madauth_schema VALUES (1)`,
  );
  return db;
}

describe('D1 adapter', () => {
  it('P5: creates the tables once when several instances start at the same time', async () => {
    const db = await worker.database('RACE');

    const stores = await Promise.all(Array.from({ length: 5 }, () => openD1Adapter(db)));

    expect(await versions(db)).toEqual([{ version: madauthSchema.version }]);
    expect(await tables(db)).toHaveLength(Object.keys(madauthSchema.models).length + 1);
    expect(await stores[4].create('setting', { id: 'methods', value: '{}', updatedAt: 1, updatedBy: null })).toBe(true);
    expect(await stores[0].findOne('setting', { id: 'methods' })).toMatchObject({ value: '{}' });
  });

  it('upgrades a database written by an older madAuth and keeps its records', async () => {
    const db = await oldDatabase('OLD');

    const store = await openD1Adapter(db);

    expect(await versions(db)).toEqual([{ version: madauthSchema.version }]);
    expect(await store.findOne('user', { id: 'usr_1' })).toMatchObject({ email: 'Ada@example.com', emailVerified: true, wrongCodes: 0, claims: null });
    expect(await store.create('session', { id: 'ses_1', userId: 'usr_1', sessionVersion: 0, authTime: null, amr: 'pwd', ip: null, browser: null, os: null, createdAt: 1, renewedAt: 1, expiresAt: 2 })).toBe(true);
  });

  it('upgrades once when several instances start at the same time', async () => {
    const db = await oldDatabase('OLD_RACE');

    await Promise.all(Array.from({ length: 5 }, () => openD1Adapter(db)));

    expect(await versions(db)).toEqual([{ version: madauthSchema.version }]);
  });

  it('leaves an older database as it was when the upgrade fails', async () => {
    const db = await oldDatabase('BROKEN');
    // In the way of a table that a later step of the upgrade creates.
    await run(db, 'CREATE TABLE madauth_session (id TEXT)');
    const before = await tables(db);

    await expect(openD1Adapter(db)).rejects.toThrow(/madauth_session already exists/);

    expect(await versions(db)).toEqual([{ version: 1 }]);
    expect(await tables(db)).toEqual(before);
    await run(db, 'DROP TABLE madauth_session');
    expect(await (await openD1Adapter(db)).findOne('user', { id: 'usr_1' })).toMatchObject({ name: 'Ada' });
  });

  it('P5: refuses a database written by a newer madAuth, and tables without a version or a version without tables', async () => {
    const newer = await worker.database('NEWER');
    await openD1Adapter(newer);
    await run(newer, `UPDATE madauth_schema SET version = ${madauthSchema.version + 1}`);
    await expect(openD1Adapter(newer)).rejects.toThrow(/Update madAuth/);

    const unversioned = await worker.database('UNVERSIONED');
    await run(unversioned, createTablesSql('sqlite'));
    await expect(openD1Adapter(unversioned)).rejects.toThrow(/Record the version/);
    await run(unversioned, `CREATE TABLE IF NOT EXISTS madauth_schema (version INTEGER NOT NULL); INSERT INTO madauth_schema VALUES (${madauthSchema.version})`);
    await expect(openD1Adapter(unversioned)).resolves.toBeTruthy();

    const emptied = await worker.database('EMPTIED');
    await run(emptied, `CREATE TABLE madauth_schema (version INTEGER NOT NULL); INSERT INTO madauth_schema VALUES (${madauthSchema.version})`);
    await expect(openD1Adapter(emptied)).rejects.toThrow(/tables are missing/);
  });

  it('rejects models and fields that are not in the schema', async () => {
    const store = await openD1Adapter(await worker.database('NAMES'));

    await expect(store.findOne('user; DROP TABLE madauth_user', {})).rejects.toThrow(/Unknown model/);
    await expect(store.findOne('user', { 'id = id OR 1': 1 })).rejects.toThrow(/Unknown field/);
  });

  it('P6: is built only on the public API, like a custom adapter', () => {
    const source = readFileSync(new URL('./d1.ts', import.meta.url), 'utf8');

    expect([...source.matchAll(/from '([^']+)'/g)].map((m) => m[1]).sort()).toEqual(['./schema.js', './sql.js']);
  });
});

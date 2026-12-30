import { readFileSync } from 'node:fs';
import mysql, { type Connection, type RowDataPacket } from 'mysql2/promise';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { schemaV1 } from '../test/schema-v1.js';
import { storeAdapterContract } from '../testing.js';
import { openMysqlAdapter, type MysqlAdapter, type MysqlAdapterOptions } from './mysql.js';
import { madauthSchema, type Row, type StoreAdapter } from './schema.js';
import { createTablesSql, upgradeTablesSql } from './sql.js';

// These tests need a database, and run against each of the two servers that has a URL:
//   docker run --rm -e MYSQL_ROOT_PASSWORD=mysql -p 3306:3306 mysql:8.4
//   docker run --rm -e MARIADB_ROOT_PASSWORD=mysql -p 3307:3306 mariadb:11
//   MYSQL_TEST_URL='mysql://root:mysql@127.0.0.1:3306/mysql?allowPublicKeyRetrieval=true' MARIADB_TEST_URL=mariadb://root:mysql@127.0.0.1:3307/mysql npm test
// Each test works in a database of its own, which is dropped at the end, so the user must be able to create some.
const servers = [
  { name: 'MySQL', url: process.env.MYSQL_TEST_URL },
  { name: 'MariaDB', url: process.env.MARIADB_TEST_URL },
];

const user = {
  id: 'usr_1',
  email: 'Ada@example.com',
  emailNormalized: 'ada@example.com',
  emailVerified: true,
  name: 'Ada',
  sessionVersion: 0,
  lastMailAt: 0,
  lastSmsAt: null,
  wrongCodes: 0,
  claims: null,
  signedUpAt: null,
  signUpMethod: null,
  preferredSecondFactor: null,
  wrongDeviceCodes: null,
  wrongDeviceCodeAt: null,
  codesLockedUntil: null,
  codeLocks: null,
  createdAt: 1,
};

const setting = (id: string, value = '{}'): Row => ({ id, value, updatedAt: 1, updatedBy: null });

const statements = (sql: string): string[] => sql.split(';').filter((part) => part.trim());

describe.each(servers)('MySQL adapter with a $name database', ({ name, url }) => {
  describe.skipIf(!url)('that is running', () => {
    let admin: Connection;
    const databases: string[] = [];
    const adapters: MysqlAdapter[] = [];

    beforeAll(async () => {
      admin = await mysql.createConnection(url!);
    });

    afterAll(async () => {
      await Promise.all(adapters.map((adapter) => adapter.close()));
      for (const database of databases) await admin.query(`DROP DATABASE ${database}`);
      await admin.end();
    });

    /** A new, empty database, whose default collation ignores case and accents as MySQL's own default does. */
    const freshDatabase = async (): Promise<string> => {
      const database = `madauth_test_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
      await admin.query(`CREATE DATABASE ${database} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
      databases.push(database);
      return database;
    };

    const urlOf = (database: string): string => {
      const own = new URL(url!);
      own.pathname = `/${database}`;
      return own.href;
    };

    /** Runs statements in a database and resolves to the last one's rows. */
    const sqlIn = async (database: string, ...sql: string[]): Promise<RowDataPacket[]> => {
      await admin.query(`USE ${database}`);
      let rows: RowDataPacket[] = [];
      for (const statement of sql.flatMap(statements)) [rows] = await admin.query<RowDataPacket[]>(statement);
      return rows;
    };

    /** Opens the adapter on a database, and closes it at the end. */
    const open = async (database: string, options: MysqlAdapterOptions = {}): Promise<MysqlAdapter> => {
      const adapter = await openMysqlAdapter(urlOf(database), options);
      adapters.push(adapter);
      return adapter;
    };

    const tablesOf = async (database: string): Promise<string[]> =>
      (await sqlIn(database, 'SELECT TABLE_NAME AS name FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1')).map((t) => t.name as string);

    /** Every column and index with its properties, to compare two databases. */
    const shapeOf = async (database: string): Promise<unknown> => ({
      columns: await sqlIn(
        database,
        'SELECT TABLE_NAME AS t, COLUMN_NAME AS c, COLUMN_TYPE AS type, IS_NULLABLE AS nullable, COLLATION_NAME AS collation FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1, 2',
      ),
      indexes: await sqlIn(database, 'SELECT TABLE_NAME AS t, COLUMN_NAME AS c, NON_UNIQUE AS n FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1, 2, 3'),
    });

    const version = `SELECT version FROM madauth_schema`;
    const recordVersion = (v: number): string => `CREATE TABLE madauth_schema (version INTEGER NOT NULL); INSERT INTO madauth_schema VALUES (${v})`;

    let shared: Promise<MysqlAdapter> | undefined;
    const sharedStore = (): Promise<MysqlAdapter> => (shared ??= freshDatabase().then((database) => open(database)));
    storeAdapterContract({ describe, it, expect }, sharedStore);

    it('creates the tables in an empty database and records their version; opening it again changes nothing', async () => {
      const database = await freshDatabase();

      const store = await open(database);
      await store.create('user', user);
      const reopened = await open(database);

      expect(await sqlIn(database, version)).toEqual([{ version: madauthSchema.version }]);
      expect(await reopened.findOne('user', { id: 'usr_1' })).toEqual(user);
    });

    it('lets several instances start at once: one creates the tables, the others wait and find them', async () => {
      const database = await freshDatabase();

      const stores = await Promise.all([open(database), open(database), open(database)]);

      expect(await sqlIn(database, version)).toEqual([{ version: madauthSchema.version }]);
      expect(await stores[0].create('user', user)).toBe(true);
      expect(await stores[2].findOne('user', { id: 'usr_1' })).toEqual(user);
    });

    describe('compares text exactly, whatever the default collation of the database is', () => {
      // Case, accents, trailing spaces, and characters that look the same or are written with two code points.
      const variants = ['resume', 'Resume', 'résume', 're\u0301sume', 'resume ', 'resume\t', 'ｒesume', 'straße', 'strasse', '😀', '😁', ''];

      it('in a primary key', async () => {
        const store = await open(await freshDatabase());

        for (const id of variants) expect(await store.create('setting', setting(id, `value of ${id}`))).toBe(true);
        for (const id of variants) expect(await store.create('setting', setting(id))).toBe(false);

        for (const id of variants) expect(await store.findMany('setting', { id })).toEqual([setting(id, `value of ${id}`)]);
        expect(await store.findOne('setting', { id: 'RESUME' })).toBe(null);
        expect(await store.findOne('setting', { id: 'resume  ' })).toBe(null);
      });

      it('in a unique field, for a new value too', async () => {
        const store = await open(await freshDatabase());

        for (const [i, emailNormalized] of variants.entries()) expect(await store.create('user', { ...user, id: `usr_${i}`, emailNormalized })).toBe(true);
        expect(await store.update('user', { emailNormalized: 'resume' }, { emailNormalized: 'RESUME' })).toBe(1);
        expect(await store.update('user', { emailNormalized: 'RESUME' }, { emailNormalized: 'résume' })).toBe(0);

        expect((await store.findOne('user', { emailNormalized: 'RESUME' }))?.id).toBe('usr_0');
        expect(await store.findOne('user', { emailNormalized: 'resume' })).toBe(null);
      });

      it('in an indexed field and in one without an index', async () => {
        const store = await open(await freshDatabase());
        for (const [i, text] of variants.entries()) {
          await store.create('verification', { id: `ver_${i}`, userId: text, purpose: text, codeHash: 'h', attempts: 0, expiresAt: 1, email: null });
        }

        for (const text of variants) {
          expect(await store.findMany('verification', { userId: text })).toHaveLength(1);
          expect(await store.findMany('verification', { purpose: text })).toHaveLength(1);
        }
        expect(await store.delete('verification', { purpose: 'resume' })).toBe(1);
      });

      it('in the order of a scan, which goes through every record once', async () => {
        const store = await open(await freshDatabase());
        for (const id of variants) await store.create('setting', setting(id));

        const scanned: string[] = [];
        for (let after: string | undefined; ; after = scanned.at(-1)) {
          const page = await store.scan('setting', { after, limit: 1 });
          if (!page.length) break;
          scanned.push(page[0]!.id as string);
        }

        expect(scanned).toEqual([...variants].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))));
      });
    });

    it('keeps long values and refuses those that are too long, instead of cutting them off', async () => {
      const store = await open(await freshDatabase());
      // More than TEXT holds, and as many characters as an indexed field takes.
      const long = setting('é'.repeat(512), JSON.stringify('ü'.repeat(100_000)));

      expect(await store.create('setting', long)).toBe(true);
      expect(await store.findOne('setting', { id: long.id })).toEqual(long);

      await expect(store.create('setting', setting('x'.repeat(513)))).rejects.toThrow(/too long/);
      expect(await store.scan('setting', { limit: 10 })).toEqual([long]);
      await store.create('user', user);
      await expect(store.update('user', { id: 'usr_1' }, { emailNormalized: 'x'.repeat(513) })).rejects.toThrow(/too long/);
      expect(await store.findOne('user', { id: 'usr_1' })).toEqual(user);
    });

    it('is strict and commits by itself even if the server is set up otherwise', async () => {
      const database = await freshDatabase();
      const [[before]] = await admin.query<RowDataPacket[]>('SELECT @@GLOBAL.sql_mode AS mode');
      await admin.query("SET GLOBAL sql_mode = 'NO_BACKSLASH_ESCAPES,ANSI_QUOTES', GLOBAL autocommit = 0");
      const store = await open(database).finally(() => admin.query('SET GLOBAL sql_mode = ?, GLOBAL autocommit = 1', [before.mode]));

      await expect(store.create('setting', setting('x'.repeat(513)))).rejects.toThrow(/too long/);
      const tricky = setting(`'; DROP TABLE madauth_user; -- \\' " \` \0 \n %`);
      expect(await store.create('setting', tricky)).toBe(true);
      expect(await (await open(database)).findOne('setting', { id: tricky.id })).toEqual(tricky);
    });

    it('returns numbers as JavaScript numbers and booleans as booleans, exactly', async () => {
      const store = await open(await freshDatabase());
      const numbers = { lastMailAt: 1_798_000_000_123, sessionVersion: Number.MAX_SAFE_INTEGER, lastSmsAt: 0, codeLocks: 0.1 };

      await store.create('user', { ...user, ...numbers });

      expect(await store.findOne('user', { id: 'usr_1' })).toEqual({ ...user, ...numbers });
      expect(await store.findOne('user', { lastMailAt: numbers.lastMailAt, emailVerified: true })).not.toBe(null);
      expect(await store.findOne('user', { emailVerified: false })).toBe(null);
    });

    it('counts a record that matched, even if the update changes nothing', async () => {
      const store = await open(await freshDatabase());
      await store.create('user', user);

      expect(await store.update('user', { id: 'usr_1' }, { name: 'Ada', createdAt: 1 })).toBe(1);
      expect(await store.update('user', { id: 'usr_2' }, { name: 'Ada' })).toBe(0);
    });

    it('gives a unique value to one of several records that ask for it at the same moment', async () => {
      const store = await open(await freshDatabase());
      const ids = Array.from({ length: 10 }, (_, i) => `usr_${i}`);
      for (const id of ids) await store.create('user', { ...user, id, emailNormalized: id });

      const counts = await Promise.all(ids.map((id) => store.update('user', { id }, { emailNormalized: 'new@example.com' })));
      const created = await Promise.all(ids.map((id) => store.create('user', { ...user, id: `${id}_new`, emailNormalized: 'other@example.com' })));

      expect(counts.reduce((sum, n) => sum + n, 0)).toBe(1);
      expect(created.filter(Boolean)).toHaveLength(1);
    });

    it('gets through a deadlock, whose victim MySQL rolls back: the statement is sent again', async () => {
      const database = await freshDatabase();
      const store = await open(database);
      await store.create('user', { ...user, id: 'usr_a', emailNormalized: 'a' });
      await store.create('user', { ...user, id: 'usr_b', emailNormalized: 'b' });
      const other = await mysql.createConnection(urlOf(database));
      try {
        // The other transaction holds b, and has written more, so that the adapter's statement becomes the victim.
        await other.query('START TRANSACTION');
        for (let i = 0; i < 20; i++) await other.query('INSERT INTO madauth_setting VALUES (?, ?, 1, NULL)', [`s${i}`, 'x']);
        await other.query("UPDATE madauth_user SET name = 'other' WHERE id = 'usr_b'");
        // Locks a, then waits for b.
        const updated = store.update('user', { name: 'Ada' }, { wrongCodes: 1 });
        await new Promise((resolve) => setTimeout(resolve, 300));
        await other.query("UPDATE madauth_user SET name = 'other' WHERE id = 'usr_a'");
        await other.query('COMMIT');

        // Sent again, it finds what the other transaction left: nobody is called Ada any more.
        expect(await updated).toBe(0);
        expect((await store.findMany('user', {})).map((u) => [u.name, u.wrongCodes])).toEqual([['other', 0], ['other', 0]]);
      } finally {
        await other.end();
      }
    });

    /** A database as madAuth's first schema version left it, with a user, upgraded to `to` with the printed SQL. */
    const olderDatabase = async (to: number): Promise<string> => {
      const database = await freshDatabase();
      const newer = upgradeTablesSql('mysql', to);
      const all = upgradeTablesSql('mysql', 1);
      await sqlIn(
        database,
        createTablesSql('mysql', schemaV1),
        "INSERT INTO madauth_user VALUES ('usr_1', 'Ada@example.com', 'ada@example.com', TRUE, 'Ada', 0, 0, 1)",
        "INSERT INTO madauth_account VALUES ('acc_1', 'usr_1', 'password:usr_1', 'hash', 0, 0, 1)",
        all.slice(0, all.length - newer.length),
        recordVersion(to),
      );
      return database;
    };

    const expectUpgraded = async (database: string, store: StoreAdapter): Promise<void> => {
      expect(await sqlIn(database, version)).toEqual([{ version: madauthSchema.version }]);
      expect(await store.findOne('user', { id: 'usr_1' })).toEqual(user);
      expect(await store.findOne('account', { id: 'acc_1' })).toMatchObject({ key: 'password:usr_1', email: null, lastUsedStep: 0, primaryUserId: null, secondFactor: null });
    };

    it('upgrades a database written by any older madAuth and keeps its records', async () => {
      const current = await freshDatabase();
      await open(current);

      for (const from of [1, 2, 3, 6, 11, 15, 17, 18]) {
        const database = await olderDatabase(from);
        const store = await open(database);

        await expectUpgraded(database, store);
        expect(await shapeOf(database)).toEqual(await shapeOf(current));
      }
    }, 60_000);

    it('finishes a creation or an upgrade that was interrupted after any statement', async () => {
      const current = await freshDatabase();
      await open(current);
      const interruptions = [
        ...[0, 1, 2, 3, 10].map((done) => ({ from: 0, done })),
        ...[1, 2, 3, 5, 6, 12, 13, 25].map((done) => ({ from: 1, done })),
      ];

      for (const { from, done } of interruptions) {
        const database = from ? await olderDatabase(from) : await freshDatabase();
        if (!from) await sqlIn(database, recordVersion(0));
        const sql = from ? upgradeTablesSql('mysql', from) : createTablesSql('mysql');
        await sqlIn(database, ...statements(sql).slice(0, done));

        const store = await open(database);

        if (from) await expectUpgraded(database, store);
        expect(await sqlIn(database, version)).toEqual([{ version: madauthSchema.version }]);
        expect(await shapeOf(database)).toEqual(await shapeOf(current));
      }
    }, 120_000);

    it('records version 0 before the first table, so an interrupted creation is told from tables of unknown version', async () => {
      const database = await freshDatabase();
      // The creation fails at a table that is in the way as a view.
      await sqlIn(database, 'CREATE TABLE x (id INT)', 'CREATE VIEW madauth_account AS SELECT id FROM x');

      await expect(open(database)).rejects.toThrow();
      expect(await tablesOf(database)).toContain('madauth_user');
      expect(await sqlIn(database, version)).toEqual([{ version: 0 }]);
      await expect(open(database, { migrate: false })).rejects.toThrow(/no madAuth tables, or not all of them/);

      await sqlIn(database, 'DROP VIEW madauth_account');
      expect(await (await open(database)).create('user', user)).toBe(true);
    });

    it('refuses a database written by a newer madAuth', async () => {
      const database = await freshDatabase();
      await sqlIn(database, recordVersion(madauthSchema.version + 1));

      await expect(open(database)).rejects.toThrow(/Update madAuth/);
    });

    it('refuses madAuth tables without a recorded version, and says how to record it', async () => {
      const database = await freshDatabase();
      await sqlIn(database, createTablesSql('mysql'));

      await expect(open(database)).rejects.toThrow(/no madauth_schema table.*INSERT INTO madauth_schema/s);
      await sqlIn(database, recordVersion(madauthSchema.version));
      expect(await (await open(database)).create('user', user)).toBe(true);
    });

    it('refuses a recorded version whose tables or columns are missing', async () => {
      const database = await freshDatabase();
      await sqlIn(database, recordVersion(madauthSchema.version));
      await expect(open(database)).rejects.toThrow(/tables are missing/);
      await expect(open(database, { migrate: false })).rejects.toThrow(/tables are missing/);

      await sqlIn(database, createTablesSql('mysql'), 'ALTER TABLE madauth_user DROP COLUMN claims', 'DROP TABLE madauth_session');
      await expect(open(database)).rejects.toThrow(/lack madauth_user\.claims, madauth_session\.id/);
    });

    it('refuses tables made by hand that compare text inexactly or cut it off; the SQL in the message repairs them', async () => {
      const database = await freshDatabase();
      // As someone may have made them for their own adapter: with the default collation, and shorter fields.
      const handmade = createTablesSql('mysql').replaceAll(/ ENGINE=.*(?=;)/g, '').replaceAll('VARCHAR(512)', 'VARCHAR(255)').replaceAll('MEDIUMTEXT', 'TEXT');
      await sqlIn(database, handmade, recordVersion(madauthSchema.version));

      const error = await open(database).catch((e: Error) => e);
      expect((error as Error).message).toMatch(/don't compare text exactly/);
      await expect(open(database, { migrate: false })).rejects.toThrow(/don't compare text exactly/);
      await sqlIn(database, (error as Error).message.split('\n').slice(1).join('\n'));

      const current = await freshDatabase();
      await open(current);
      await open(database);
      expect(await shapeOf(database)).toEqual(await shapeOf(current));
    });

    it('with migrate false, changes no tables: refuses an empty or older database, opens an up-to-date one', async () => {
      const empty = await freshDatabase();
      await expect(open(empty, { migrate: false })).rejects.toThrow(/no madAuth tables.*schema --dialect mysql/s);
      expect(await tablesOf(empty)).toEqual([]);

      const older = await olderDatabase(1);
      await expect(open(older, { migrate: false })).rejects.toThrow(/--from 1/);
      expect(await sqlIn(older, version)).toEqual([{ version: 1 }]);

      const current = await freshDatabase();
      await open(current);
      const store = await open(current, { migrate: false });
      expect(await store.create('user', user)).toBe(true);
    });

    it('refuses a URL without a database', async () => {
      const own = new URL(url!);
      own.pathname = '/';

      await expect(openMysqlAdapter(own.href)).rejects.toThrow(/names no database/);
    });

    /** The adapter's connections to a database, as the server sees them. */
    const connectionsTo = async (database: string): Promise<number[]> => {
      const [rows] = await admin.query<RowDataPacket[]>('SELECT ID AS id FROM information_schema.PROCESSLIST WHERE DB = ? AND ID <> CONNECTION_ID()', [database]);
      return rows.map((row) => row.id as number);
    };

    it('survives a failover: a connection that dies while idle is replaced, without ending the process', async () => {
      const database = await freshDatabase();
      const store = await open(database);
      await store.create('user', user);
      const logged = vi.spyOn(console, 'warn').mockImplementation(() => {});

      await admin.query('USE mysql');
      const ids = await connectionsTo(database);
      expect(ids.length).toBeGreaterThan(0);
      for (const id of ids) await admin.query(`KILL ${id}`);
      await vi.waitFor(() => expect(logged).toHaveBeenCalledWith(expect.stringContaining('the next query opens a new one')));
      expect(logged).toHaveBeenCalledTimes(ids.length);
      logged.mockRestore();

      expect(await store.findOne('user', { id: 'usr_1' })).toEqual(user);
    });

    it('fails a request whose connection dies under it once, without sending the statement again', async () => {
      const database = await freshDatabase();
      const store = await open(database);
      await store.create('user', user);
      const logged = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const other = await mysql.createConnection(urlOf(database));
      await other.query('START TRANSACTION');
      await other.query("UPDATE madauth_user SET name = 'other' WHERE id = 'usr_1'");
      await admin.query('USE mysql');
      const ids = (await connectionsTo(database)).filter((id) => id !== other.threadId);

      const updated = store.update('user', { id: 'usr_1' }, { wrongCodes: 1 }).catch((e: Error) => e);
      await new Promise((resolve) => setTimeout(resolve, 200));
      for (const id of ids) await admin.query(`KILL ${id}`);

      expect(await updated).toBeInstanceOf(Error);
      await other.end();
      logged.mockRestore();
      expect((await store.findOne('user', { id: 'usr_1' }))?.wrongCodes).toBe(0);
    });

    it('closes a connection whose statement failed, as it may lead to a former primary that is read-only now', async () => {
      const database = await freshDatabase();
      const store = await open(database);
      await store.create('user', user);
      await admin.query('USE mysql');
      const [before] = await connectionsTo(database);

      await expect(store.update('user', { id: 'usr_1' }, { emailNormalized: 'x'.repeat(513) })).rejects.toThrow();
      expect(await store.findOne('user', { id: 'usr_1' })).toEqual(user);

      await vi.waitFor(async () => expect(await connectionsTo(database)).not.toContain(before));
    });

    it('replaces a connection the server ended at its idle limit; MySQL says so, which is logged as information', async () => {
      const database = await freshDatabase();
      const [[before]] = await admin.query<RowDataPacket[]>('SELECT @@GLOBAL.wait_timeout AS seconds');
      await admin.query('SET GLOBAL wait_timeout = 1');
      const store = await open(database).finally(() => admin.query('SET GLOBAL wait_timeout = ?', [before.seconds]));
      const warned = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const informed = vi.spyOn(console, 'info').mockImplementation(() => {});
      await store.create('user', user);

      const [expected, other] = name === 'MySQL' ? [informed, warned] : [warned, informed];
      await vi.waitFor(() => expect(expected).toHaveBeenCalledWith(expect.stringContaining('the next query opens a new one')), { timeout: 5000 });
      expect(other).not.toHaveBeenCalled();
      informed.mockRestore();
      warned.mockRestore();

      expect(await store.findOne('user', { id: 'usr_1' })).toEqual(user);
    }, 10_000);

    it('encrypts with ssl-mode=REQUIRED, and checks the certificate with VERIFY_CA and VERIFY_IDENTITY', async () => {
      const database = await freshDatabase();
      const withMode = (mode: string) => {
        const own = new URL(urlOf(database));
        own.searchParams.set('ssl-mode', mode);
        return own.href;
      };
      const store = await openMysqlAdapter(withMode('REQUIRED'));
      adapters.push(store);

      expect(await store.create('user', user)).toBe(true);
      const [rows] = await admin.query<RowDataPacket[]>(
        name === 'MySQL'
          ? "SELECT s.VARIABLE_VALUE AS cipher FROM performance_schema.status_by_thread s JOIN performance_schema.threads t USING (THREAD_ID) WHERE s.VARIABLE_NAME = 'Ssl_cipher' AND t.PROCESSLIST_DB = ?"
          : "SELECT 'not shown by MariaDB' AS cipher",
        [database],
      );
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row.cipher).not.toBe('');
      // The servers' own certificates are signed by nobody Node knows.
      for (const mode of ['VERIFY_CA', 'VERIFY_IDENTITY', 'verify_identity']) await expect(openMysqlAdapter(withMode(mode))).rejects.toThrow(/certificate/);
    });

    it('rejects models and fields that are not in the schema', async () => {
      const store = await sharedStore();

      await expect(store.findOne('user; DROP TABLE madauth_user', {})).rejects.toThrow(/Unknown model/);
      await expect(store.findOne('user', { 'id = id OR 1': 1 })).rejects.toThrow(/Unknown field/);
    });

    it('gets through many concurrent sign-ins, sign-outs and clean-ups without an error', async () => {
      const store = await open(await freshDatabase());
      const session = (id: string, userId: string, expiresAt: number): Row => ({ id, userId, sessionVersion: 0, authTime: 1, amr: 'pwd', ip: null, browser: null, os: null, createdAt: 1, renewedAt: 1, expiresAt });

      await Promise.all(
        Array.from({ length: 20 }, async (_, worker) => {
          for (let i = 0; i < 15; i++) {
            const [id, userId] = [`ses_${worker}_${i}`, `usr_${i % 3}`];
            expect(await store.create('session', session(id, userId, i % 2 ? 1 : 100))).toBe(true);
            await store.update('session', { id, userId }, { renewedAt: 2 });
            if (i % 5 === 0) await store.delete('session', { userId });
            if (i % 7 === 0) await store.deleteExpired!('session', 50);
          }
        }),
      );
    }, 60_000);
  });
});

describe('MySQL adapter', () => {
  it('rejects an unreachable database when it is opened', async () => {
    await expect(openMysqlAdapter('mysql://madauth:secret@127.0.0.1:1/madauth')).rejects.toThrow(/ECONNREFUSED/);
  });

  it('rejects a URL it can not use as it is meant, without printing the password', async () => {
    const error = await openMysqlAdapter('mysql://madauth:se/cr#et@db:3306/madauth').catch((e: Error) => e);
    expect((error as Error).message).toMatch(/not a valid URL.*%40/);
    expect((error as Error).message).not.toContain('se/cr');
    await expect(openMysqlAdapter('mysql://127.0.0.1:1/madauth?ssl-mode=PREFERRED')).rejects.toThrow(/ssl-mode must be/);
    await expect(openMysqlAdapter('mysql://127.0.0.1:1/madauth?ssl-mode=REQUIRED&ssl-ca=/ca.pem')).rejects.toThrow(/ssl-ca needs/);
  });

  it('refuses a connectionLimit with which it could never connect, or would without a limit', async () => {
    for (const limit of ['0', '-1', '1.5', 'many', '']) {
      await expect(openMysqlAdapter(`mysql://127.0.0.1:1/madauth?connectionLimit=${limit}`)).rejects.toThrow(/connectionLimit must be an integer of 1 or more/);
    }
    await expect(openMysqlAdapter('mysql://127.0.0.1:1/madauth', { pool: { connectionLimit: 0 } })).rejects.toThrow(/connectionLimit must be/);
    await expect(openMysqlAdapter('mysql://127.0.0.1:1/madauth?connectionLimit=1')).rejects.toThrow(/ECONNREFUSED/);
  });

  it('is built only on the public API, like a custom adapter', () => {
    const source = readFileSync(new URL('./mysql.ts', import.meta.url), 'utf8');
    const imports = [...source.matchAll(/from '([^']+)'/g)].map((m) => m[1]);

    expect(imports.sort()).toEqual(['./schema.js', './sql.js', 'mysql2/promise', 'node:fs']);
    // Only type imports from mysql2: the package is loaded when the adapter is opened.
    expect(source).toMatch(/import type \{[^}]*\} from 'mysql2\/promise'/);
    // esbuild takes an import() without a catch as required, and an app that bundles madAuth may not have the package.
    expect(source).toMatch(/await import\('mysql2\/promise'\)\.catch\(/);
  });
});

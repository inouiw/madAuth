// A store adapter for MySQL and MariaDB, built only on madAuth's public API, exactly as a custom adapter would be.
// Published as `@madauth/server/mysql`. It needs the `mysql2` package.
//
// The tables are the ones `createTablesSql('mysql')` creates. The schema version they have is kept in the table
// `madauth_schema`; opening the adapter creates or upgrades the tables under a named lock, so several instances can
// start at the same time.
import { readFileSync } from 'node:fs';
import type { Pool, PoolConnection, PoolOptions, ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { expiryField, madauthSchema, type FieldDef, type Row, type StoreAdapter, type Value, type Where } from './schema.js';
import { columnName, columnType, createTablesSql, tableName, upgradeTablesSql } from './sql.js';

export interface MysqlAdapterOptions {
  /**
   * Default true: create the tables in an empty database and upgrade older ones. False: only check that the
   * tables are up to date, for a database user that may not change tables (see "MySQL and MariaDB" in docs/server.md).
   */
  migrate?: boolean;
  /** Further settings of the connection pool, e.g. `connectionLimit` (default 10) or `ssl`. They win over the URL's. */
  pool?: PoolOptions;
}

/** A MySQL or MariaDB store adapter; `close` ends its connections. */
export type MysqlAdapter = StoreAdapter & { close(): Promise<void> };

/** The table that holds the schema version of madAuth's tables, in one row; 0 while they are being created. */
const VERSION_TABLE = 'madauth_schema';
/** How long an instance waits for another one that creates or upgrades the tables. */
const MIGRATION_LOCK_SECONDS = 600;

/**
 * What madAuth relies on, whatever the server's defaults are: a value that is too long is an error, never cut off,
 * and every statement is a transaction of its own.
 */
const SESSION_SQL = "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION', autocommit = 1";

/** The collations that compare strings exactly: MySQL's (since 8.0.17) and MariaDB's (since 10.2). */
const EXACT_COLLATIONS = ['utf8mb4_nopad_bin', 'utf8mb4_0900_bin'];

/** A `unique` or primary-key value exists already. */
const ER_DUP_ENTRY = 1062;
/** InnoDB chose the statement as the victim of a deadlock and rolled it back completely. */
const ER_LOCK_DEADLOCK = 1213;
/** The effect of a CREATE TABLE, DROP TABLE, ADD COLUMN or CREATE INDEX is there already. */
const ALREADY_DONE = [1050, 1051, 1060, 1061];

const MAX_TRIES = 5;

const errno = (error: unknown): number | undefined => (error as { errno?: number } | null)?.errno;

/**
 * Connects to the MySQL or MariaDB database at `url` (`mysql://user:password@host:3306/database`), creates or
 * upgrades madAuth's tables, and resolves to the adapter. Rejects if the database can't be reached, was written by a
 * newer madAuth, has tables that don't compare strings exactly, or, with `migrate: false`, is not up to date.
 */
export async function openMysqlAdapter(url: string, options: MysqlAdapterOptions = {}): Promise<MysqlAdapter> {
  const fromUrl = connectionOptions(url);
  // Loaded here, so importing madAuth works without the mysql2 package. The catch tells esbuild that it may be missing,
  // so an app that bundles madAuth (e.g. the AWS template) and uses another database doesn't need to install it.
  const { createPool } = await import('mysql2/promise').catch((e: unknown) => Promise.reject(e));
  const connectionLimit = options.pool?.connectionLimit ?? fromUrl.connectionLimit ?? 10;
  // mysql2 takes 0 as no limit, and never opens a connection for a negative one.
  if (!Number.isInteger(connectionLimit) || connectionLimit < 1) throw new Error('connectionLimit must be an integer of 1 or more');
  const pool = createPool({
    ...fromUrl,
    connectTimeout: 10_000,
    // Connections that nobody needs any more are closed after a minute (mysql2 only does so below the limit), long
    // before the server's wait_timeout, and with a goodbye, so the server doesn't log them as aborted.
    maxIdle: Math.max(1, connectionLimit - 1),
    gracefulEnd: true,
    ...options.pool,
  });
  const connect = connectionsOf(pool);
  await prepareDatabase(connect, options.migrate ?? true).catch(async (e: unknown) => {
    await pool.end();
    throw e;
  });
  return { ...createStore(connect), close: () => pool.end() };
}

/**
 * The URL as mysql2 takes it. mysql2 ignores the `ssl-mode` that hosted databases put in their URLs, and would
 * connect without encryption; it means here what it means to MySQL's own programs. Other parameters are mysql2's.
 */
function connectionOptions(url: string): PoolOptions {
  if (!URL.canParse(url)) throw new Error('not a valid URL: write special characters of the user name and password URL-encoded, e.g. %40 for @');
  const parsed = new URL(url);
  const mode = parsed.searchParams.get('ssl-mode')?.toUpperCase();
  const ca = parsed.searchParams.get('ssl-ca');
  const limit = parsed.searchParams.get('connectionLimit');
  parsed.searchParams.delete('ssl-mode');
  parsed.searchParams.delete('ssl-ca');
  const verify = mode === 'VERIFY_CA' || mode === 'VERIFY_IDENTITY';
  if (mode !== undefined && !verify && mode !== 'REQUIRED' && mode !== 'DISABLED') {
    throw new Error(`ssl-mode must be VERIFY_IDENTITY, VERIFY_CA, REQUIRED or DISABLED but is "${mode}"`);
  }
  if (ca !== null && !verify) throw new Error('ssl-ca needs ssl-mode=VERIFY_IDENTITY or ssl-mode=VERIFY_CA: without it the certificate is not checked');
  return {
    uri: parsed.href,
    ...(limit === null ? {} : { connectionLimit: Number(limit) }),
    ...(mode === 'REQUIRED' ? { ssl: { rejectUnauthorized: false } } : {}),
    ...(verify ? { ssl: { rejectUnauthorized: true, verifyIdentity: mode === 'VERIFY_IDENTITY', ...(ca === null ? {} : { ca: readFileSync(ca, 'utf8') }) } } : {}),
  };
}

/**
 * The level at which a failed connection is logged. MySQL ending one that was idle for longer than its
 * `wait_timeout` is expected, e.g. after an AWS Lambda instance was frozen, and needs no attention. Every other
 * cause, e.g. a failover or a network failure, is a warning; so is MariaDB's `wait_timeout`, which it doesn't name.
 */
function failedConnectionLogLevel(error: unknown): 'info' | 'warn' {
  // ER_CLIENT_INTERACTION_TIMEOUT. mysql2 gives the number as the code of an error that no statement was waiting for.
  return (error as { code?: unknown } | null)?.code === 4031 ? 'info' : 'warn';
}

type Connect = () => Promise<PoolConnection>;

/** Gives out the pool's connections, each set up on its first use. */
function connectionsOf(pool: Pool): Connect {
  const ready = new WeakSet<object>();
  return async () => {
    const connection = await pool.getConnection();
    const core = connection.connection;
    if (ready.has(core)) return connection;
    // A connection that fails, e.g. when the primary fails over, is dropped by the pool, which opens a new one for
    // the next query. Without a listener its errors (there can be several) would end the process.
    let failed = false;
    core.on('error', (e: Error) => {
      if (failed) return;
      failed = true;
      console[failedConnectionLogLevel(e)](`[madauth] MySQL: a connection failed, the next query opens a new one: ${e.message}`);
    });
    await connection.query(SESSION_SQL).catch((e: unknown) => {
      connection.destroy();
      throw e;
    });
    ready.add(core);
    return connection;
  };
}

function createStore(connect: Connect): StoreAdapter {
  const fieldsOf = (model: string): Record<string, FieldDef> => {
    const fields = (madauthSchema.models as Record<string, { fields: Record<string, FieldDef> }>)[model]?.fields;
    if (!fields) throw new Error(`Unknown model "${model}"`);
    return fields;
  };

  // Only field names from the schema reach the SQL text; values are always bound parameters.
  const column = (fields: Record<string, FieldDef>, field: string): string => {
    if (!fields[field]) throw new Error(`Unknown field "${field}"`);
    return `\`${columnName(field)}\``;
  };

  const primaryKey = (fields: Record<string, FieldDef>): string => column(fields, Object.keys(fields).find((field) => fields[field].primaryKey)!);

  const whereSql = (fields: Record<string, FieldDef>, where: Where): { sql: string; params: Value[] } => {
    const parts = Object.entries(where).map(([field, value]) => `${column(fields, field)} ${value === null ? 'IS NULL' : '= ?'}`);
    return { sql: parts.length ? ` WHERE ${parts.join(' AND ')}` : '', params: Object.values(where).filter((value) => value !== null) };
  };

  const fromSql = (fields: Record<string, FieldDef>, raw: Record<string, unknown>): Row =>
    Object.fromEntries(
      Object.entries(fields).map(([field, def]) => {
        const value = raw[columnName(field)] as Value;
        return [field, def.type === 'boolean' && value !== null ? value === 1 : value];
      }),
    );

  const limitSql = (limit: number): string => ` LIMIT ${Math.max(0, Math.floor(limit))}`;

  /**
   * Runs a statement as a prepared one. A value that another record has already changes nothing: MySQL rolls the
   * statement back, and it counts 0 records. A deadlock's victim was rolled back too, so it is sent again. Nothing
   * else is: a write sent again after e.g. a lost connection could count twice, e.g. a single-use code.
   */
  const run = async <T extends RowDataPacket[] | ResultSetHeader>(sql: string, params: Value[], tries = MAX_TRIES): Promise<T | 'duplicate'> => {
    const connection = await connect();
    const result = await connection.execute<T>(sql, params).then(
      ([rows]) => ({ rows }),
      (error: unknown) => ({ error }),
    );
    if (!('error' in result) || errno(result.error) === ER_DUP_ENTRY || errno(result.error) === ER_LOCK_DEADLOCK) {
      connection.release();
    } else {
      // Another connection may do better, e.g. when this one leads to a former primary that is read-only now.
      connection.destroy();
    }
    if (!('error' in result)) return result.rows;
    if (errno(result.error) === ER_DUP_ENTRY) return 'duplicate';
    if (errno(result.error) === ER_LOCK_DEADLOCK && tries > 1) return run<T>(sql, params, tries - 1);
    throw result.error;
  };

  const select = async (fields: Record<string, FieldDef>, sql: string, params: Value[]): Promise<Row[]> => {
    const rows = await run<RowDataPacket[]>(sql, params);
    return rows === 'duplicate' ? [] : rows.map((raw) => fromSql(fields, raw));
  };

  /** The number of records a statement wrote. For an UPDATE, those that matched, changed or not (mysql2's FOUND_ROWS). */
  const write = async (sql: string, params: Value[]): Promise<number> => {
    const result = await run<ResultSetHeader>(sql, params);
    return result === 'duplicate' ? 0 : result.affectedRows;
  };

  return {
    // Not INSERT IGNORE, which would also cut off values that are too long.
    async create(model, data) {
      const fields = fieldsOf(model);
      const names = Object.keys(data);
      const sql = `INSERT INTO ${tableName(model)} (${names.map((f) => column(fields, f)).join(', ')}) VALUES (${names.map(() => '?').join(', ')})`;
      return (await write(sql, names.map((f) => data[f]))) === 1;
    },

    async findOne(model, where) {
      const fields = fieldsOf(model);
      const w = whereSql(fields, where);
      return (await select(fields, `SELECT * FROM ${tableName(model)}${w.sql}${limitSql(1)}`, w.params))[0] ?? null;
    },

    async findMany(model, where, opts = {}) {
      const fields = fieldsOf(model);
      const w = whereSql(fields, where);
      return select(fields, `SELECT * FROM ${tableName(model)}${w.sql}${opts.limit === undefined ? '' : limitSql(opts.limit)}`, w.params);
    },

    // A concurrent update of the same record waits for this one and then checks its WHERE again, so a filter
    // on the old value lets only one of them through. Not UPDATE IGNORE, for the reason INSERT IGNORE is not used.
    async update(model, where, patch) {
      const fields = fieldsOf(model);
      const names = Object.keys(patch);
      if (!names.length) return 0;
      const w = whereSql(fields, where);
      const sql = `UPDATE ${tableName(model)} SET ${names.map((f) => `${column(fields, f)} = ?`).join(', ')}${w.sql}`;
      return write(sql, [...names.map((f) => patch[f]), ...w.params]);
    },

    async delete(model, where) {
      const w = whereSql(fieldsOf(model), where);
      return write(`DELETE FROM ${tableName(model)}${w.sql}`, w.params);
    },

    // In the order of the primary key, so a page goes on after `after` whether or not that record still exists.
    async scan(model, { after, limit }) {
      const fields = fieldsOf(model);
      const id = primaryKey(fields);
      const from = after === undefined ? '' : ` WHERE ${id} > ?`;
      return select(fields, `SELECT * FROM ${tableName(model)}${from} ORDER BY ${id}${limitSql(limit)}`, after === undefined ? [] : [after]);
    },

    async deleteExpired(model, now) {
      const fields = fieldsOf(model);
      const field = expiryField(fields);
      if (!field) throw new Error(`"${model}" records don't expire`);
      return write(`DELETE FROM ${tableName(model)} WHERE ${column(fields, field)} <= ?`, [now]);
    },
  };
}

/** Makes the database ready for the adapter, on one connection. */
async function prepareDatabase(connect: Connect, migrate: boolean): Promise<void> {
  const connection = await connect();
  await checkAndMigrate(connection, migrate).catch((e: unknown) => {
    // Closing the connection releases the lock.
    connection.destroy();
    throw e;
  });
  connection.release();
}

/** Checks the server, creates or upgrades the tables if `migrate` allows it, and checks the result. */
async function checkAndMigrate(db: PoolConnection, migrate: boolean): Promise<void> {
  const [[server]] = await db.query<RowDataPacket[]>(
    'SELECT DATABASE() AS name, VERSION() AS version, ' +
      '(SELECT MAX(COLLATION_NAME) FROM information_schema.COLLATIONS WHERE COLLATION_NAME IN (?)) AS collation',
    [EXACT_COLLATIONS],
  );
  if (server.name === null) throw new Error('the URL names no database: mysql://<user>:<password>@<host>:3306/<database>');
  if (server.collation === null) throw new Error(`madAuth needs MySQL 8.0.17 or MariaDB 10.2 or newer, but the server is ${server.version}`);
  if (migrate) await migrateTables(db);
  else checkVersion(await schemaVersion(db), false);
  await checkColumns(db, server.collation as string);
}

/**
 * The schema version of the tables: 0 without tables or with tables whose creation was interrupted, null for madAuth
 * tables without a recorded version. Throws for a recorded version without the tables.
 */
async function schemaVersion(db: PoolConnection): Promise<number | null> {
  const [found] = await db.query<RowDataPacket[]>('SELECT TABLE_NAME AS name FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?)', [
    [VERSION_TABLE, tableName('user')],
  ]);
  const tables = found.some((table) => table.name === tableName('user'));
  const recorded = found.some((table) => table.name === VERSION_TABLE) ? await recordedVersion(db) : undefined;
  if (recorded === undefined) return tables ? null : 0;
  // A newer version is left to checkVersion, which refuses it either way.
  if (!tables && recorded > 0 && recorded <= madauthSchema.version) {
    throw new Error(
      `${VERSION_TABLE} records madAuth schema version ${recorded}, but the madAuth tables are missing. ` +
        `Restore them, or DROP TABLE ${VERSION_TABLE} to start with an empty database.`,
    );
  }
  return recorded;
}

async function recordedVersion(db: PoolConnection): Promise<number | undefined> {
  const [rows] = await db.query<RowDataPacket[]>(`SELECT version FROM ${VERSION_TABLE}`);
  return rows[0]?.version as number | undefined;
}

/**
 * Creates the tables in an empty database and upgrades older ones, under a named lock: an instance that starts at the
 * same time waits, then finds the tables up to date. Refuses a database written by a newer madAuth.
 *
 * MySQL commits every CREATE and ALTER by itself, so a start that dies half-way leaves some of them done. The version
 * is therefore recorded last (and 0 before the first table), and the next start runs the statements again, skipping
 * those that are done.
 */
async function migrateTables(db: PoolConnection): Promise<void> {
  // The lock is the server's, not the database's, so its name has the database in it (hashed: names end at 64 characters).
  const lock = "CONCAT('madauth_', LEFT(SHA2(DATABASE(), 256), 40))";
  const [[{ locked }]] = await db.query<RowDataPacket[]>(`SELECT GET_LOCK(${lock}, ${MIGRATION_LOCK_SECONDS}) AS locked`);
  if (locked !== 1) throw new Error(`another instance has been creating or upgrading the tables for ${MIGRATION_LOCK_SECONDS / 60} minutes`);

  const version = checkVersion(await schemaVersion(db), true);
  if (version < madauthSchema.version) {
    if (version === 0) {
      await db.query(`CREATE TABLE IF NOT EXISTS ${VERSION_TABLE} (version INTEGER NOT NULL) ENGINE=InnoDB`);
      if ((await recordedVersion(db)) === undefined) await db.query(`INSERT INTO ${VERSION_TABLE} (version) VALUES (0)`);
    }
    const sql = version === 0 ? createTablesSql('mysql') : upgradeTablesSql('mysql', version);
    // One by one: no statement has a semicolon within.
    for (const statement of sql.split(';').filter((part) => part.trim())) {
      await db.query(statement).catch((e: unknown) => (ALREADY_DONE.includes(errno(e) ?? 0) ? undefined : Promise.reject(e)));
    }
    await db.query(`UPDATE ${VERSION_TABLE} SET version = ${madauthSchema.version}`);
  }
  await db.query(`SELECT RELEASE_LOCK(${lock})`);
}

/**
 * Checks that the tables have every column, and that their strings are compared exactly and are long enough: tables
 * that were made by hand for a custom adapter may not be. A mistake here would let two addresses that differ only in
 * an accent be the same user.
 */
async function checkColumns(db: PoolConnection, collation: string): Promise<void> {
  const [found] = await db.query<RowDataPacket[]>(
    'SELECT TABLE_NAME AS tab, COLUMN_NAME AS col, COLLATION_NAME AS collation, CHARACTER_MAXIMUM_LENGTH AS length FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()',
  );
  const columns = new Map(found.map((c) => [`${c.tab}.${c.col}`, c]));
  const expected = Object.entries(madauthSchema.models as Record<string, { fields: Record<string, FieldDef> }>).flatMap(([model, { fields }]) =>
    Object.entries(fields).map(([field, def]) => ({ table: tableName(model), column: columnName(field), def, type: columnType('mysql', def) })),
  );

  const missing = expected.filter((e) => !columns.has(`${e.table}.${e.column}`));
  if (missing.length) {
    throw new Error(
      `The madAuth tables lack ${missing.map((e) => `${e.table}.${e.column}`).join(', ')}, although ${VERSION_TABLE} records version ${madauthSchema.version}. ` +
        `Add what is missing with the SQL from "npx @madauth/server schema --dialect mysql".`,
    );
  }

  const wrong = expected.filter(({ table, column, def, type }) => {
    const actual = columns.get(`${table}.${column}`)!;
    const needed = Number(/\((\d+)\)/.exec(type)?.[1] ?? 2 ** 24 - 1);
    return def.type === 'string' && (!EXACT_COLLATIONS.includes(actual.collation as string) || Number(actual.length) < needed);
  });
  if (wrong.length) {
    const alter = [...new Set(wrong.map((e) => e.table))].map((table) => {
      const changes = wrong.filter((e) => e.table === table).map((e) => `MODIFY \`${e.column}\` ${e.type} CHARACTER SET utf8mb4 COLLATE ${collation}${e.def.nullable ? '' : ' NOT NULL'}`);
      return `ALTER TABLE ${table} ${changes.join(', ')};`;
    });
    throw new Error(`The madAuth tables have columns that don't compare text exactly (case, accents, trailing spaces) or are too short. Change them, then start again:\n${alter.join('\n')}`);
  }
}

/** The version, if madAuth can use the tables (after upgrading them, if `upgrade`); throws an explanation if not. */
function checkVersion(version: number | null, upgrade: boolean): number {
  const current = madauthSchema.version;
  if (version === null) {
    throw new Error(
      `The database has madAuth tables but no ${VERSION_TABLE} table with their schema version. Record the version ` +
        `they were created for (see "MySQL and MariaDB" in docs/server.md): CREATE TABLE ${VERSION_TABLE} (version INTEGER NOT NULL); ` +
        `INSERT INTO ${VERSION_TABLE} VALUES (<version>);`,
    );
  }
  if (version > current) {
    throw new Error(`The database uses madAuth schema version ${version}, but this madAuth only knows version ${current}. Update madAuth.`);
  }
  if (version < current && !upgrade) {
    throw new Error(
      version === 0
        ? `The database has no madAuth tables, or not all of them, and creating them is turned off. Create them with the SQL from ` +
            `"npx @madauth/server schema --dialect mysql", then CREATE TABLE ${VERSION_TABLE} (version INTEGER NOT NULL); ` +
            `INSERT INTO ${VERSION_TABLE} VALUES (${current});`
        : `The database uses madAuth schema version ${version}, this madAuth needs version ${current}, and upgrading ` +
            `is turned off. Run the SQL from "npx @madauth/server schema --dialect mysql --from ${version}", then ` +
            `UPDATE ${VERSION_TABLE} SET version = ${current};`,
    );
  }
  return version;
}

// A store adapter for Cloudflare D1, built only on madAuth's public API, exactly as a custom adapter would be.
// Published as `@madauth/server/d1`. It runs in a Worker, which gets the database as a binding.
//
// The tables are the ones `createTablesSql('sqlite')` creates: D1 is SQLite. The schema version they have is kept in
// the table `madauth_schema` (D1 has no `PRAGMA user_version`); opening the adapter creates or upgrades the tables in
// one transaction, which fails as a whole when another instance was faster.
import { expiryField, madauthSchema, type FieldDef, type Row, type StoreAdapter, type Value, type Where } from './schema.js';
import { columnName, createTablesSql, tableName, upgradeTablesSql } from './sql.js';

/** What madAuth uses of a D1 binding (`D1Database` of `@cloudflare/workers-types` fits). */
export interface D1DatabaseLike {
  prepare(sql: string): D1StatementLike;
  /** Runs the statements in one transaction: all of them, or none if one fails. */
  batch(statements: D1StatementLike[]): Promise<unknown[]>;
}

export interface D1StatementLike {
  bind(...values: unknown[]): D1StatementLike;
  all(): Promise<{ results: unknown[] }>;
  run(): Promise<{ meta: { changes: number } }>;
}

type SqlValue = string | number | null;

/** The table that holds the schema version of madAuth's tables, in one row. */
const VERSION_TABLE = 'madauth_schema';

/**
 * Creates or upgrades madAuth's tables in the D1 database `db`, a binding of the Worker, and resolves to the adapter.
 * Rejects if the database can't be reached or was written by a newer madAuth.
 *
 * Every query goes to the database's primary: without D1's Sessions API, read replicas are never asked, so a session
 * that was ended or a code that was used is so for every request at once. Nothing is sent again by madAuth: a write
 * sent twice could count twice, e.g. a single-use code.
 */
export async function openD1Adapter(db: D1DatabaseLike): Promise<StoreAdapter> {
  await migrate(db);

  const fieldsOf = (model: string): Record<string, FieldDef> => {
    const fields = (madauthSchema.models as Record<string, { fields: Record<string, FieldDef> }>)[model]?.fields;
    if (!fields) throw new Error(`Unknown model "${model}"`);
    return fields;
  };

  // Only field names from the schema reach the SQL text; values are always bound parameters.
  const column = (fields: Record<string, FieldDef>, field: string): string => {
    if (!fields[field]) throw new Error(`Unknown field "${field}"`);
    return columnName(field);
  };

  const toSql = (value: Value): SqlValue => (typeof value === 'boolean' ? (value ? 1 : 0) : value);

  const whereSql = (fields: Record<string, FieldDef>, where: Where): { sql: string; params: SqlValue[] } => {
    const parts = Object.entries(where).map(([field, value]) => `${column(fields, field)} ${value === null ? 'IS NULL' : '= ?'}`);
    return {
      sql: parts.length ? ` WHERE ${parts.join(' AND ')}` : '',
      params: Object.values(where).filter((value) => value !== null).map(toSql),
    };
  };

  const fromSql = (fields: Record<string, FieldDef>, raw: Record<string, unknown>): Row =>
    Object.fromEntries(
      Object.entries(fields).map(([field, def]) => {
        const value = raw[columnName(field)] as Value;
        return [field, def.type === 'boolean' && value !== null ? value === 1 : value];
      }),
    );

  const limitSql = (limit: number): string => ` LIMIT ${Math.max(0, Math.floor(limit))}`;

  const select = async (fields: Record<string, FieldDef>, sql: string, params: SqlValue[]): Promise<Row[]> =>
    (await db.prepare(sql).bind(...params).all()).results.map((raw) => fromSql(fields, raw as Record<string, unknown>));

  /** The number of records a statement wrote. */
  const write = async (sql: string, params: SqlValue[]): Promise<number> => (await db.prepare(sql).bind(...params).run()).meta.changes;

  return {
    async create(model, data) {
      const fields = fieldsOf(model);
      const names = Object.keys(data);
      const sql =
        `INSERT INTO ${tableName(model)} (${names.map((f) => column(fields, f)).join(', ')}) ` +
        `VALUES (${names.map(() => '?').join(', ')}) ON CONFLICT DO NOTHING`;
      return (await write(sql, names.map((f) => toSql(data[f])))) === 1;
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

    async update(model, where, patch) {
      const fields = fieldsOf(model);
      const names = Object.keys(patch);
      if (!names.length) return 0;
      const w = whereSql(fields, where);
      // A unique value another record has leaves the record as it was, uncounted (OR IGNORE skips that row).
      const ignore = names.some((f) => fields[f]?.unique) ? ' OR IGNORE' : '';
      const sql = `UPDATE${ignore} ${tableName(model)} SET ${names.map((f) => `${column(fields, f)} = ?`).join(', ')}${w.sql}`;
      return write(sql, [...names.map((f) => toSql(patch[f])), ...w.params]);
    },

    async delete(model, where) {
      const w = whereSql(fieldsOf(model), where);
      return write(`DELETE FROM ${tableName(model)}${w.sql}`, w.params);
    },

    // In the order of the primary key, so a page goes on after `after` whether or not that record still exists.
    async scan(model, { after, limit }) {
      const fields = fieldsOf(model);
      const id = column(fields, Object.keys(fields).find((field) => fields[field].primaryKey)!);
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

/** The schema version of the tables: 0 without madAuth tables. Throws if it is not recorded, or recorded without the tables. */
async function schemaVersion(db: D1DatabaseLike): Promise<number> {
  const { results } = await db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?)")
    .bind(VERSION_TABLE, tableName('user'))
    .all();
  const names = (results as { name: string }[]).map((table) => table.name);
  const versioned = names.includes(VERSION_TABLE);
  const tables = names.includes(tableName('user'));
  if (!versioned && !tables) return 0;
  const recorded = versioned ? ((await db.prepare(`SELECT version FROM ${VERSION_TABLE}`).all()).results as { version: number }[])[0]?.version : undefined;
  if (recorded === undefined) {
    throw new Error(
      `The database has madAuth tables but no schema version in ${VERSION_TABLE}. Record the version they were created for ` +
        `(see "Cloudflare D1" in docs/server.md): CREATE TABLE IF NOT EXISTS ${VERSION_TABLE} (version INTEGER NOT NULL); ` +
        `INSERT INTO ${VERSION_TABLE} VALUES (<version>);`,
    );
  }
  if (!tables) {
    throw new Error(
      `${VERSION_TABLE} records madAuth schema version ${recorded}, but the madAuth tables are missing. ` +
        `Restore them, or DROP TABLE ${VERSION_TABLE} to start with an empty database.`,
    );
  }
  if (recorded > madauthSchema.version) {
    throw new Error(
      `The database uses madAuth schema version ${recorded}, but this madAuth only knows version ${madauthSchema.version}. Update madAuth.`,
    );
  }
  return recorded;
}

/**
 * Creates the tables in an empty database and upgrades older ones; refuses a database written by a newer madAuth.
 *
 * D1 has no lock an instance could hold, but a batch is one transaction. Its first statement fails unless the version
 * is still the one the instance read, so of several instances that start at once only one changes the tables; an
 * interrupted batch leaves them as they were. The instances that lost find the tables up to date.
 */
async function migrate(db: D1DatabaseLike): Promise<void> {
  const version = await schemaVersion(db);
  const current = madauthSchema.version;
  if (version === current) return;
  const sql =
    version === 0
      ? [`CREATE TABLE ${VERSION_TABLE} (version INTEGER NOT NULL)`, `INSERT INTO ${VERSION_TABLE} (version) VALUES (${current})`, ...statements(createTablesSql('sqlite'))]
      : // NULL is refused by NOT NULL, which undoes the batch.
        [`UPDATE ${VERSION_TABLE} SET version = CASE version WHEN ${version} THEN ${current} END`, ...statements(upgradeTablesSql('sqlite', version))];
  const error = await db.batch(sql.map((statement) => db.prepare(statement))).then(
    () => undefined,
    (e: unknown) => e,
  );
  if (error !== undefined && (await schemaVersion(db)) !== current) throw error;
}

/** The statements of madAuth's own SQL, none of which has a semicolon within. */
const statements = (sql: string): string[] =>
  sql
    .split(';')
    .map((statement) => statement.trim())
    .filter(Boolean);

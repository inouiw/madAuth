// The demo MCP server's notes: a few short notes per user, which chat apps list, add and delete with the scopes
// notes:read and notes:write. In memory for local development, in DynamoDB on madauth.com.
import { DeleteItemCommand, PutItemCommand, QueryCommand, type DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { randomUUID } from 'node:crypto';

/** How many notes a user keeps at most, and how long one is: a demo, not a notebook. */
export const MAX_NOTES = 20;
export const MAX_NOTE_LENGTH = 500;
/** A note goes 30 days after it was written, also when its user deleted their account in the meantime. */
export const NOTE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export interface Note {
  id: string;
  text: string;
  createdAt: number;
}

export type AddResult = { note: Note } | { error: 'too_many' };

export interface NotesStore {
  /** The user's notes that haven't expired, oldest first. */
  list(userId: string): Promise<Note[]>;
  /** Adds a note, unless the user has {@link MAX_NOTES} already. */
  add(userId: string, text: string): Promise<AddResult>;
  /** Deletes one of the user's notes; false if they have none with this id. */
  remove(userId: string, id: string): Promise<boolean>;
}

const newNote = (text: string): Note => ({ id: randomUUID(), text, createdAt: Date.now() });
const alive = (note: Note, now: number): boolean => note.createdAt + NOTE_TTL_MS > now;

export class MemoryNotes implements NotesStore {
  private readonly notes = new Map<string, Note[]>();

  async list(userId: string): Promise<Note[]> {
    const now = Date.now();
    return (this.notes.get(userId) ?? []).filter((note) => alive(note, now));
  }

  async add(userId: string, text: string): Promise<AddResult> {
    const current = await this.list(userId);
    if (current.length >= MAX_NOTES) return { error: 'too_many' };
    const note = newNote(text);
    this.notes.set(userId, [...current, note]);
    return { note };
  }

  async remove(userId: string, id: string): Promise<boolean> {
    const current = await this.list(userId);
    const rest = current.filter((note) => note.id !== id);
    this.notes.set(userId, rest);
    return rest.length < current.length;
  }
}

/**
 * A table with the partition key `userId` and the sort key `id` (strings), and DynamoDB's TTL on `ttl`, which
 * deletes a note once it expired (within days; until then, {@link list} leaves it out).
 */
export class DynamoNotes implements NotesStore {
  constructor(
    private readonly client: DynamoDBClient,
    private readonly table: string,
  ) {}

  async list(userId: string): Promise<Note[]> {
    const res = await this.client.send(
      new QueryCommand({ TableName: this.table, KeyConditionExpression: 'userId = :u', ExpressionAttributeValues: { ':u': { S: userId } } }),
    );
    const now = Date.now();
    return (res.Items ?? [])
      .map((item) => ({ id: item.id.S!, text: item.text.S!, createdAt: Number(item.createdAt.N) }))
      .filter((note) => alive(note, now))
      .sort((a, b) => a.createdAt - b.createdAt);
  }

  async add(userId: string, text: string): Promise<AddResult> {
    if ((await this.list(userId)).length >= MAX_NOTES) return { error: 'too_many' };
    const note = newNote(text);
    await this.client.send(
      new PutItemCommand({
        TableName: this.table,
        Item: {
          userId: { S: userId },
          id: { S: note.id },
          text: { S: note.text },
          createdAt: { N: String(note.createdAt) },
          ttl: { N: String(Math.ceil((note.createdAt + NOTE_TTL_MS) / 1000)) },
        },
      }),
    );
    return { note };
  }

  async remove(userId: string, id: string): Promise<boolean> {
    const res = await this.client.send(new DeleteItemCommand({ TableName: this.table, Key: { userId: { S: userId }, id: { S: id } }, ReturnValues: 'ALL_OLD' }));
    return res.Attributes !== undefined;
  }
}

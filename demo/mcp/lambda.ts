// The demo MCP server on madauth.com: a Lambda behind CloudFront (site/infra), at /demo/mcp and its metadata at
// /.well-known/oauth-protected-resource/demo/mcp, with the notes in DynamoDB.
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { Hono } from 'hono';
import { handle } from 'hono/aws-lambda';
import { DynamoNotes } from './notes.js';
import { mcpHandler } from './server.js';

const env = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set.`);
  return value;
};

const mcp = mcpHandler({
  issuer: env('MADAUTH_ISSUER'),
  resource: env('MCP_RESOURCE'),
  notes: new DynamoNotes(new DynamoDBClient({}), env('NOTES_TABLE')),
});

const app = new Hono();
app.all('*', (c) => mcp(c.req.raw));

export const handler = handle(app);

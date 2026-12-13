// The demo MCP server for local development (npm run dev:mcp): on port 8791, which the demo's Vite server
// proxies at /mcp and /.well-known/oauth-protected-resource/mcp; the notes stay in memory.
import { serve } from '@hono/node-server';
import { MemoryNotes } from './notes.js';
import { mcpHandler } from './server.js';

const port = Number(process.env.MCP_PORT ?? 8791);
const issuer = process.env.MADAUTH_ISSUER ?? 'http://localhost:3000';
const resource = process.env.MCP_RESOURCE ?? `${issuer}/mcp`;

const mcp = mcpHandler({ issuer, resource, notes: new MemoryNotes() });
serve({ fetch: mcp, port }, () => console.log(`Demo MCP server on port ${port}, for ${resource} (madAuth: ${issuer})`));

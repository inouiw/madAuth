// The demo's MCP server: what Claude and ChatGPT connect to as a custom connector. madAuth is its authorization
// server: a chat app finds madAuth through this server's protected resource metadata (RFC 9728), signs the user
// in there with its client ID metadata document, and calls the tools with an access token for this resource.
// See "Chat apps and other third-party clients" in docs/server.md.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { createRemoteJWKSet, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import { MAX_NOTE_LENGTH, MAX_NOTES, type NotesStore } from './notes.js';

export interface McpOptions {
  /** madAuth's issuer, e.g. `https://madauth.com`. */
  issuer: string;
  /** This server's URL, the resource chat apps ask madAuth for, e.g. `https://madauth.com/demo/mcp`. */
  resource: string;
  notes: NotesStore;
  /** The keys access tokens are checked with. Default: madAuth's JWKS. */
  keys?: JWTVerifyGetKey;
  /** For the user info endpoint. */
  fetch?: typeof fetch;
}

/** The scopes the tools use, as the demo lists them (public/api-scopes.json), and the OpenID ones for whoami. */
const SCOPES = ['notes:read', 'notes:write', 'profile', 'email'];

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id, Last-Event-ID',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id',
};

const withCors = (res: Response): Response => {
  const headers = new Headers(res.headers);
  for (const [name, value] of Object.entries(CORS)) headers.set(name, value);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
};

interface AccessToken extends JWTPayload {
  sub: string;
  scope?: string;
  client_id?: string;
}

/** A request handler (Web `Request` → `Response`): the MCP endpoint at the resource's path, and its metadata. */
export function mcpHandler(opts: McpOptions): (req: Request) => Promise<Response> {
  const resourcePath = new URL(opts.resource).pathname;
  const metadataPath = `/.well-known/oauth-protected-resource${resourcePath}`;
  const metadataUrl = `${new URL(opts.resource).origin}${metadataPath}`;
  const keys = opts.keys ?? createRemoteJWKSet(new URL(`${opts.issuer}/.well-known/jwks.json`));
  const fetcher = opts.fetch ?? fetch;

  /** 401 with where to sign in (RFC 9728, section 5.1): chat apps start the authorization from it. */
  const unauthorized = (error?: string): Response =>
    Response.json(
      { error: error ?? 'invalid_token', error_description: error ? 'The access token is invalid or expired.' : 'Sign in with madAuth first.' },
      {
        status: 401,
        headers: {
          ...CORS,
          'WWW-Authenticate': `Bearer resource_metadata="${metadataUrl}", scope="${SCOPES.join(' ')}"${error ? `, error="${error}"` : ''}`,
        },
      },
    );

  /** The token's claims if it is an access token of madAuth's for this resource; null otherwise. */
  const verified = async (token: string): Promise<AccessToken | null> =>
    jwtVerify<AccessToken>(token, keys, { issuer: opts.issuer, audience: opts.resource, typ: 'at+jwt' }).then(
      ({ payload }) => (typeof payload.sub === 'string' ? payload : null),
      () => null,
    );

  return async (req) => {
    const { pathname } = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (pathname === metadataPath && req.method === 'GET') {
      return Response.json(
        {
          resource: opts.resource,
          authorization_servers: [opts.issuer],
          scopes_supported: SCOPES,
          bearer_methods_supported: ['header'],
          resource_name: 'madAuth demo notes',
          resource_documentation: 'https://github.com/inouiw/madAuth/blob/main/demo/README.md#chat-apps',
        },
        { headers: { ...CORS, 'Cache-Control': 'public, max-age=300' } },
      );
    }
    if (pathname !== resourcePath) return Response.json({ error: 'not_found' }, { status: 404, headers: CORS });

    const bearer = /^Bearer (\S+)$/i.exec(req.headers.get('authorization') ?? '')?.[1];
    if (!bearer) return unauthorized();
    const token = await verified(bearer);
    if (!token) return unauthorized('invalid_token');

    const server = buildServer(opts, token, bearer, fetcher);
    // Stateless: every request stands alone, as on a Lambda; answers come as JSON, not as a stream.
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    return withCors(await transport.handleRequest(req));
  };
}

const text = (value: unknown) => ({ content: [{ type: 'text' as const, text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] });
const failure = (message: string) => ({ ...text(message), isError: true });

/** The tools for one request: only those the token's scopes allow. */
function buildServer(opts: McpOptions, token: AccessToken, bearer: string, fetcher: typeof fetch): McpServer {
  const scopes = (token.scope ?? '').split(' ');
  const server = new McpServer({ name: 'madauth-demo-notes', title: 'madAuth demo notes', version: '1.0.0' });

  server.registerTool(
    'whoami',
    {
      title: 'Who am I',
      description: "The signed-in madAuth demo user: their ID, and their name and e-mail address if the user shared them (scopes profile and email).",
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async () => {
      const res = await fetcher(`${opts.issuer}/auth/oidc/userinfo`, { headers: { Authorization: `Bearer ${bearer}` } }).catch(() => null);
      // 401: the user's sessions ended (a password reset, signing out everywhere): the connection has to start again.
      if (res?.status === 401) return failure("madAuth no longer accepts this connection's sign-in: reconnect the madAuth demo.");
      if (!res?.ok) return failure('madAuth could not be asked who the user is. Try again later.');
      return text({ ...(await res.json()), scopes, client: token.client_id });
    },
  );

  if (scopes.includes('notes:read')) {
    server.registerTool(
      'list_notes',
      {
        title: 'List notes',
        description: `The user's notes in the madAuth demo, oldest first (at most ${MAX_NOTES}; each goes after 30 days).`,
        annotations: { readOnlyHint: true, openWorldHint: false },
      },
      async () => text(await opts.notes.list(token.sub)),
    );
  }

  if (scopes.includes('notes:write')) {
    server.registerTool(
      'add_note',
      {
        title: 'Add a note',
        description: `Adds a note for the user in the madAuth demo (at most ${MAX_NOTE_LENGTH} characters, ${MAX_NOTES} notes).`,
        inputSchema: { text: z.string().trim().min(1).max(MAX_NOTE_LENGTH).describe('The note') },
        annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
      },
      async ({ text: note }) => {
        const added = await opts.notes.add(token.sub, note);
        return 'error' in added ? failure(`The user has ${MAX_NOTES} notes already: delete one first.`) : text(added.note);
      },
    );
    server.registerTool(
      'delete_note',
      {
        title: 'Delete a note',
        description: 'Deletes one of the user’s notes in the madAuth demo, by its id (from list_notes).',
        inputSchema: { id: z.string().min(1).max(100).describe('The note’s id') },
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
      },
      async ({ id }) => ((await opts.notes.remove(token.sub, id)) ? text('Deleted.') : failure('The user has no note with this id.')),
    );
  }
  return server;
}

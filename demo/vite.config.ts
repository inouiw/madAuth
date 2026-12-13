import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The madAuth server (npm run dev:server). Proxying keeps it on the demo's origin, so its cookies are first-party.
const madauthServer = process.env.MADAUTH_SERVER ?? 'http://localhost:8787';
// The demo MCP server (npm run dev:mcp), for chat apps: its resource is http://localhost:3000/mcp.
const mcpServer = process.env.MCP_SERVER ?? 'http://localhost:8791';

export default defineConfig({
  // The path the demo is served under, e.g. DEMO_BASE=/demo/ on madauth.com. The page links are relative.
  base: process.env.DEMO_BASE ?? '/',
  resolve: {
    // Use the library source directly so edits hot-reload without rebuilding it. The entry without the dialog
    // comes first: the package name alone would match it too.
    alias: [
      { find: '@madauth/web/client', replacement: fileURLToPath(new URL('../packages/web/src/client.ts', import.meta.url)) },
      { find: '@madauth/web', replacement: fileURLToPath(new URL('../packages/web/src/index.ts', import.meta.url)) },
      { find: '@madauth/google-identity', replacement: fileURLToPath(new URL('../packages/google-identity/src/index.ts', import.meta.url)) },
    ],
  },
  build: {
    rollupOptions: {
      // Two pages: the built-in dialog (index) and a custom login screen.
      input: {
        index: fileURLToPath(new URL('index.html', import.meta.url)),
        custom: fileURLToPath(new URL('custom.html', import.meta.url)),
      },
    },
  },
  server: {
    // The demo's Google client allows the origins http://localhost:3000 and http://localhost.
    port: 3000,
    strictPort: true,
    proxy: {
      // Before /.well-known, which is madAuth's: the first match wins.
      '/.well-known/oauth-protected-resource': mcpServer,
      '/mcp': mcpServer,
      '/auth': madauthServer,
      '/.well-known': madauthServer,
    },
  },
});

# madAuth demo

The demo at https://madauth.com/demo/: the sign-in dialog, the signed-in user's claims and a button for every call a signed-in user can make. To run it locally, see [Development](../docs/development.md).

| Path | |
| --- | --- |
| `index.html`, `src/main.ts` | The demo page with the built-in dialog |
| `custom.html`, `src/custom.ts` | A custom login screen built with the same library |
| `public/api-scopes.json` | The demo's example scopes (`notes:read`, `notes:write`), for API keys and chat apps |
| `mcp/` | The demo's MCP server, for Claude and ChatGPT |

## Chat apps

The demo has an MCP server, so Claude and ChatGPT can connect to the demo as a custom connector, with madAuth as the authorization server (see [Chat apps and other third-party clients](../docs/server.md#chat-apps-and-other-third-party-clients)). Its URL is `https://madauth.com/demo/mcp`, and the demo page shows it under "Connected chat apps".

- **Claude:** Settings → Connectors → Add custom connector, with that URL. **ChatGPT:** Settings → Apps & Connectors → Advanced → Developer mode, then Create, with that URL and OAuth.
- The chat app finds madAuth through the server's protected resource metadata (`/.well-known/oauth-protected-resource/demo/mcp`, [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), signs the user in on the demo page and asks for their consent there, in madAuth's dialog (`Madauth.showConsentDialog()`). The user sees the connection under "Connected chat apps" and can disconnect it.
- **Tools**, by the scopes the user gave: `whoami` (the user's ID, and their name and e-mail address with `profile` and `email`), `list_notes` (`notes:read`), `add_note` and `delete_note` (`notes:write`). A user keeps at most 20 notes of up to 500 characters; each goes 30 days after it was written, also when its user deleted their account.
- **The code:** [`mcp/server.ts`](mcp/server.ts) checks each call's access token offline (madAuth's JWKS, the issuer, `typ` `at+jwt`, `aud` its own URL) and offers the tools the token's scopes allow; [`mcp/lambda.ts`](mcp/lambda.ts) runs it on madauth.com (AWS Lambda, notes in DynamoDB, see [site/infra](../site/infra/README.md)), [`mcp/dev.ts`](mcp/dev.ts) locally (notes in memory).

**Locally**, `npm run dev:mcp` starts it on port 8791, which the demo's Vite server proxies at `http://localhost:3000/mcp`. A chat app can't reach your computer, but Claude Code can, and so can any MCP client on it. As an admin, allow chat apps first:

```js
await Madauth.admin.setSettings({
  thirdPartyClients: {
    hosts: ['claude.ai', 'chatgpt.com'],
    resources: ['http://localhost:3000/mcp'],
    scopes: ['notes:read', 'notes:write', 'profile', 'email'],
    consentUrl: '/',
  },
});
```

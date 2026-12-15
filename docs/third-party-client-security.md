# Third-party client security

What madAuth does so that chat apps such as Claude and ChatGPT, which connect to your app's MCP server without being registered, get only what the user gave them, and nothing in the user's name that the user didn't. For how to set them up, see [Chat apps and other third-party clients](server.md#chat-apps-and-other-third-party-clients). The tests that check these rules mention this file, so update it when you change them.

Code: [`packages/server/src/third-party-clients.ts`](../packages/server/src/third-party-clients.ts) (the setting, the client ID URLs and fetching their documents), [`connections.ts`](../packages/server/src/connections.ts) (consents and waiting authorizations), [`routes/oidc-endpoints.ts`](../packages/server/src/routes/oidc-endpoints.ts) (the authorization and the tokens) and [`routes/connections.ts`](../packages/server/src/routes/connections.ts) (the consent page's calls and the connections).

## Only the chat apps an admin allows

A client ID metadata document proves only that whoever asks controls the URL's host. So madAuth takes a document only from a host an admin listed (`hosts`), exactly that host, no subdomain: anyone else, also another chat product, can't ask your users for access in your app's name, nor make a consent page show a name of its choosing. A new chat app is a change of the setting. madAuth offers no dynamic client registration, which would let anyone register.

The client ID is compared as a string, as the draft says, so madAuth takes it only in its canonical form (https, the host in lower case, no port, user name, query, fragment or `.` segments, a path other than `/`): two ways of writing one URL never count as two clients, nor one as another's.

## Fetching a document is no way into your network

madAuth fetches a URL that comes from the request, so it guards against server-side request forgery:

- **https only, on an allowed host.** Nothing else is ever fetched.
- **No redirects:** a 3xx answer is refused, never followed, so an allowed host can't send madAuth elsewhere.
- **No private addresses:** the host is resolved first, and madAuth doesn't fetch when any of its addresses is this computer, a private network, link-local (such as the cloud metadata address `169.254.169.254`) or another special-use range (RFC 6890), also as an IPv4 address in IPv6. The fetch resolves the host again, so a host that answers differently the second time (DNS rebinding) could still reach such an address; that takes control of an allowed host's DNS, and the answer would have to be a valid document for its URL.
- **Small and quick:** at most 10 KB, within 5 seconds.
- **Failures:** an unusable answer (a redirect, a 4xx, too large, not JSON, not valid) is remembered for a minute only, so anyone who names made-up client IDs on an allowed host gets at most one fetch per URL a minute, and a fixed document works again quickly; a transient failure (no answer, a 5xx, a timeout) isn't remembered, and a document that worked stays usable for a day while the host fails, so an outage there doesn't disconnect users.

## Public clients with PKCE and exact redirect URIs

A chat app runs in the browser or as an app: it can't keep a secret. madAuth takes it as a public client only (`none`), with PKCE (`S256`) on every authorization, and refuses a document that names a secret or only methods with one. The code goes only to a redirect URI the document lists, exactly as written, except those on the user's own computer (a native app such as Claude Code listens on any free port, RFC 8252). The authorization answers with `iss` (RFC 9207), so a chat app connected to several servers can tell whose answer it got.

## Tokens only for your MCP server, with only the scopes allowed

- **The audience is the resource.** A chat app must ask for a resource an admin listed, and its access token's `aud` is that resource, not the client: your MCP server takes only tokens for itself, and your other endpoints, which check for their own audience (or take sessions, which are no access tokens), refuse them. A token request may not change the resource.
- **Only the scopes the admin allows:** `openid`, `offline_access`, and what `scopes` lists of your app's scopes, `profile` and `email`. madAuth's own scopes, which carry admin powers, are never given, and an admin can't allow them. Any other scope is refused (`invalid_scope`), not silently dropped, so the chat app knows.
- **Never more than the user may:** a scope that needs a role goes only to a user who holds it, and every refresh drops scopes whose role the user lost, that the admin no longer allows or that your app no longer lists, as for API keys at every use.
- **15 minutes:** access tokens are checked offline and can't be taken back, so they are short; the refresh token, 30 days after its last use, is what keeps the chat connected.

## Consent the user gave, on your page

- **Asked on your app's page, with the client's name and host:** the page shows the name from the document next to the host it came from (`claude.ai`), and what each scope allows. Consent covers this client and these scopes; a request for more asks again.
- **Only the user who was signed in decides it, once:** the waiting authorization is bound to the user who was signed in when it came, and its id (192 random bits) works for ten minutes and for one answer. Your page answers through the web library, so a POST from another site is refused (madAuth checks the `Origin` of every call with a session).
- **Only right after signing in.** A connection outlives the session, like an API key. Someone who took over a session must not be able to connect their own chat account to the user's, so asking for consent takes a sign-in within the last ten minutes: an older session is ended and the login page signs the user in first, and the approval must come within 20 minutes of the sign-in (`reauth_required` otherwise). A chat app the user already consented to reconnects without a new sign-in.
- **Cancel is final for this request:** the chat app gets `access_denied`, and the request is gone.

## Ending a connection

- **The user disconnects** a chat app in your app (`Madauth.connections.revoke`): its consent, its refresh tokens and its unused codes go at once, without a recent sign-in, since it only takes access away. Every code exchange and refresh checks the consent after writing the new refresh token, so one that ran at the same time as the disconnect gets `invalid_grant` and its token goes too. Its last access token works until it expires, within 15 minutes.
- **A refresh token used twice ends its chain** (RFC 9700): whoever holds the newer one, the chat app or whoever took a token, connects again. The exception is the token used last, for a minute and only until the new one is used: it gets the same new token again, so a lost answer or two refreshes at once don't disconnect the chat. Someone who took a token and uses it within that minute isn't noticed then, but once the chat app and they refresh more than a minute apart, or the second of the two comes after the newer token was used. The server logs why a refresh was refused, never the token.
- **What ends the sessions ends the connections:** a password reset or change, resetting the user's sign-in, ending the user's other sessions and deleting the account. The consent carries the user's session version, as the refresh tokens do, so the chat app asks for consent again after a new sign-in.
- **An admin takes a host off the list:** its chat apps can't authorize or refresh any more (`invalid_client`).

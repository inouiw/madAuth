# Enterprise connection security

How madAuth protects the sign-in through a company's own identity provider, for app developers and for whoever runs the server. Each section links to the code that implements it. The tests that check these rules (`packages/server/src/enterprise.test.ts`) mention this file, so update it when you change them.

An [enterprise connection](server.md#enterprise-connections) is an OpenID Connect provider with e-mail domains. The admin who adds it hands the identity of everyone in these domains to that identity provider: whoever administers it can sign in as any user of the domains, admins of your app among them. Everything below keeps it at that, and at nothing more.

## Trusted for its domains only

The address the identity provider tells must be in one of the connection's domains, at every sign-in, whatever else it says. Otherwise the sign-in is refused (`sso_domain_mismatch`): no session, no account, nothing joined. A returning account is held to the same rule twice more: the address of the madAuth user it belongs to must be in the domains as well, so a user who [moved to another address](sign-in-methods.md#changing-the-address) is out of the company's reach, and the domains are the connection's current ones, so one taken away stops working at once.

- **Whole domains.** Domains are compared exactly, in lower case and in their ASCII form (Punycode): `acme.com` covers neither `mail.acme.com` nor `acme.com.evil.com`, and a look-alike with Cyrillic letters is another domain. A subdomain counts when it is listed itself.
- **One connection per domain.** Adding or changing a connection with a domain another one has is refused, checked in the same write that stores it.
- **No public mail services.** gmail.com, outlook.com, gmx.de and other well-known ones are refused. The list can't be complete.
- **The domains aren't proven.** madAuth asks for no DNS record. Before you add a connection, make sure the domains belong to the company that runs the identity provider: a wrong one gives it that domain's users.

Code: `inDomains`, `normalizeDomain` and `parseDomains` in [`enterprise.ts`](../packages/server/src/enterprise.ts), `resolveConnectionUser` in [`routes/enterprise.ts`](../packages/server/src/routes/enterprise.ts), `add` and `update` in [`providers.ts`](../packages/server/src/providers.ts).

## Which addresses the identity provider vouches for

Many company identity providers (Microsoft Entra ID among them) send no `email_verified`. The admin already trusts the provider with the domain, so an address without it counts. One the provider itself doesn't vouch for never does (`email_unverified`):

- `email_verified` that is there and not `true`: some identity providers let users type their own address, and say so this way.
- Microsoft Entra ID: `xms_edov` (an [optional claim](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference): the domain's owner was verified) that is there and not true. Add the claim to the app registration's ID token: Microsoft says the `email` claim alone "isn't guaranteed to be correct".
- Google (`https://accounts.google.com`): the account must be one of the company's Workspace, with `hd` one of the domains, since anyone can make a Google account with any address ([Google](https://developers.google.com/identity/openid-connect/openid-connect)).
- No address at all, neither in the ID token nor from userinfo. The user is never asked to type one, and no confirmation e-mail takes the provider's place.

The identity provider must be the company's own. For Microsoft Entra ID the issuer must be one tenant's: with `common`, `organizations` or `consumers`, the admin of any tenant could give their users your customer's addresses (the "nOAuth" attack). gitlab.com, LinkedIn, Slack, Apple and other issuers where anyone has an account are refused.

If the company's identity provider lets users change their own address without checking it and sends no `email_verified`, one employee can sign in as another. That is the company's to prevent; ask when you set the connection up.

Code: `addressDisowned` and `connectionIssuerProblem` in [`enterprise.ts`](../packages/server/src/enterprise.ts), `addressOf` in [`oidc.ts`](../packages/server/src/oidc.ts).

## Existing users, new users

- **An existing user with a confirmed address** (whether its domain is spelled in Unicode or in Punycode) signs in to their account, and the connection joins their methods (`user.method_added`). Unlike with other providers, no sign-in with an earlier method is needed first: the admin's choice of the domains stands for it. A user has one account of a connection: when the company makes theirs anew, the new one takes the old one's place. An address the company gives to a new employee therefore opens the former one's account; delete users who left. When the former one still works there under another address, and has signed in with it since, the new one is refused (`email_taken`) until the renamed user [changes their address](sign-in-methods.md#changing-the-address) in your app as well. Before that sign-in madAuth can't know of the new address.
- **An existing user whose address was never confirmed** is refused (`sso_account_unconfirmed`), and nothing about them changes: someone else may have signed up with the address and know the password. **So anyone can hold up a colleague's first company sign-in** by signing up with their address and not confirming it. The owner of the address ends that by confirming it (the e-mail, or a password reset), an admin by deleting the user. The same applies after an admin [reset the user's sign-in](server.md#resetting-a-users-sign-in), which makes the address unconfirmed.
- **A new address** gets an account at the first sign-in, confirmed, after your sign-up check (`user.signing_up`). With `signUp: false` it is refused (`sso_sign_up_disabled`).
- **Never by hand.** The connection can't be added to a signed-in user with `link=1`: it would tie an account to a user with another address.

Code: `resolveConnectionUser` and `joinUser` in [`routes/enterprise.ts`](../packages/server/src/routes/enterprise.ts), `addressForms` in [`enterprise.ts`](../packages/server/src/enterprise.ts).

## Other methods, second factor, sessions

- **The other methods stay.** Users of a connected domain can still use a password, a passkey or another provider that is on. madAuth doesn't force the company's sign-in on them, so an employee who left the company can still sign in with a password they had set: delete the user, or reset their sign-in and end their sessions.
- **The second factor** follows the connection's own policy in the [sign-in settings](server.md#sign-in-methods), `none` unless you choose another: the company's identity provider asks for its own. What it says about that (`amr`) isn't looked at. With `none`, a user who has an authenticator app for their password sign-in isn't asked for it here.
- **Signing out at the company** doesn't end madAuth's session, and an account disabled there keeps its session until it ends. End it with `Madauth.admin.sessions.end`.
- **Removing a connection** ends its sign-ins at once; its users stay, with their confirmed addresses, and can use the e-mail link or a password reset if these are on. `removeProvider(id, { dryRun: true })` counts those with no other method.

## The flow

It is the [OpenID Connect provider's](server.md#openid-connect-provider-setup): the authorization code with PKCE, a `state` in a signed cookie, a `nonce`, the code exchanged with the client secret (stored encrypted by the key service), and the ID token's signature, issuer, audience and time checked. In addition, the callback's `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) must be the provider's issuer when it is there, and must be there when the discovery document says the provider sends it: a server with many identity providers is where one could pass off another's answer as its own.

**The start link** (`/auth/providers/<id>/start` without `return_to`) begins this flow like the button would; it carries no identity and no token, so there is nothing in it to steal or replay. Like any sign-in link, it can sign a visitor in at a site they didn't mean to open, with their own company account. It ends only at a page of `ALLOWED_ORIGINS` (`target_link_uri`), else at your login page, and an `iss` other than the connection's is refused.

Code: [`routes/oidc.ts`](../packages/server/src/routes/oidc.ts), `issuerNamed` in [`oidc.ts`](../packages/server/src/oidc.ts), `startLinkTarget` in [`routes/enterprise.ts`](../packages/server/src/routes/enterprise.ts).

## What strangers learn

`GET /auth/config` says that there is a connection (`sso: true`), not which. `POST /auth/sso/find` answers for an address whether its domain has one, with the connection's id and name: who knows a company's domain learns that it signs in here. It looks at the domain only, so the answer is the same whether or not the address has an account. The address typed goes on to the identity provider as `login_hint`, through a cookie of five minutes, so madAuth's URLs and access logs don't have it.

## Not covered yet

- SAML 2.0 ([#51](https://github.com/inouiw/madAuth/issues/51)). It will have no sign-in started at the identity provider with an assertion of its own; the start link takes its place.
- Forcing the users of a domain to sign in with their connection.
- Proving a domain with a DNS record, organizations, and SCIM.

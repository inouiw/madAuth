# Running the madAuth server

`@madauth/server` signs users in with Google, with GitHub, with e-mail & password, with a passwordless e-mail link or with an authenticator app (TOTP), asks for a second factor (the app, or a code by SMS) when the policy says so, and issues the madAuth session. You can run it with Node, as a Docker container, an AWS Lambda function, an Azure Function or a Cloudflare Worker.

To set it up on your machine step by step, see [Getting started](getting-started.md).

Every user is stored, whichever way they sign in, through a [store adapter](#custom-store-adapter): SQLite, [Postgres](#postgres), [MySQL and MariaDB](#mysql-and-mariadb), [Amazon DynamoDB](#dynamodb) and [Cloudflare D1](#cloudflare-d1) are built in, and other databases need a small adapter of your own. A user has one id (`usr_…`) and one e-mail address, and one account per sign-in method they have: the password, the Google account (known by Google's stable `sub`), the GitHub account (known by GitHub's user id), the authenticator app, the e-mail link, and the phone number for SMS codes. A method signs in only users who have it: a Google or GitHub sign-in with the address of a user who signs in with a password (and perhaps the authenticator app) is refused (`403 other_method`; after a redirect flow, `madauth_error=other_method`), since whoever controls that account must not get past them. The one exception is a sign-up nobody finished (its e-mail link was never used, or the app was never set up): a Google or GitHub sign-in with its address takes that user over and drops the unproven password. "Forgot password?" only resets a password that exists: a user who signs in with Google or GitHub alone gets an e-mail that says how they sign in instead (`email.send_password_reset_no_password`), and the answer is the same as for any address.

## How it works

1. The browser signs in:
   - with Google, either in the browser with FedCM / One Tap (`GoogleFedcm`), through the server-side redirect flow (`GoogleRedirect`), or with an ID token the app obtained itself, e.g. natively in a Capacitor app (`Madauth.google.signIn`, see [Custom UI](custom-ui.md#an-id-token-the-app-obtained-itself)). The server verifies Google's ID token: signature, issuer, audience, expiry, nonce and a verified e-mail address.
   - or with GitHub (`GitHub`), through the server-side redirect flow: GitHub has no other. The server exchanges the code, reads the account from GitHub's API and takes an address GitHub has verified. See [GitHub security](github-security.md).
   - or with Microsoft (personal accounts and Entra ID work accounts) or another OpenID Connect provider, through the server-side redirect flow. The server exchanges the code and verifies the ID token; an address the provider doesn't vouch for is confirmed by e-mail first. See [Microsoft security](microsoft-security.md).
   - or with an e-mail address and password (`Password`). The server checks the password against its scrypt hash; new accounts confirm their address first. See [Password security](password-security.md).
   - or with an e-mail link (`EmailLink`): the address, then the link or the code from the e-mail madAuth sends. A new address is signed up on first use. See [E-mail link security](email-link-security.md).
   - or with a code from the authenticator app (`Authenticator`): as the second step after Google, GitHub, the password or the e-mail link, when the [sign-in policy](#sign-in-methods) asks for it, or on its own with the e-mail address. See [Authenticator app](#authenticator-app).
   - The second step can also be a code sent by SMS to a phone the user added, next to the app. See [SMS codes](#sms-codes).
2. The server finds or creates the user, and sets its own session: an ES256-signed JWT in an HttpOnly cookie named `madauth_session`, with the user's [claims](#claims). It is short-lived and renewed without the user noticing; see [Sessions](#sessions).
3. Your app backends verify that JWT with [`createSessionVerifier`](#verifying-the-session-in-your-backend) or any JWT library, using the public key at `/.well-known/jwks.json`.

> **Same site required.** The session is a cookie, so the madAuth server must be on the same site as your app, for example `auth.example.com` and `app.example.com`, or the same origin behind a reverse proxy. Browsers block third-party cookies, so cross-site setups do not work.

## Configuration

All settings are environment variables. `npx @madauth/server init` asks for the main ones and writes them to a `.env` file, with new keys: one that signs the sessions and, with a webhook, one that signs the webhook calls (see [Getting started](getting-started.md)).

| Variable | Required | Description |
| --- | --- | --- |
| `MADAUTH_ISSUER` | yes | Public base URL of the server, e.g. `https://auth.example.com`. Used as the JWT issuer and for the callbacks of the redirect flows, `<issuer>/auth/providers/<id>/callback` (e.g. `google`, `github`). |
| `MADAUTH_KEY_SERVICE` | yes | Where madAuth keeps its keys: `aws-kms`, in AWS KMS, where they never leave it (see [AWS KMS](#aws-kms)), `vault-transit`, the same in HashiCorp Vault or OpenBao (see [Vault and OpenBao](#vault-and-openbao)), or `local`, in the server's memory, from `MADAUTH_SIGNING_KEY`. There is no default: see [Key service](#key-service). |
| `MADAUTH_SIGNING_KEY` | with `local` | Private ES256 key (JWK JSON) that signs the sessions; the keys that hash the codes and encrypt the stored secrets are derived from it. Or a set of keys, the newest first, to [rotate](#rotating-the-signing-key) it: `{"keys":[<new>,<old>]}`; an RS256 key in the set signs the ID tokens of the OpenID Connect clients that need it (see [RS256 ID tokens](#rs256-id-tokens)), an Ed25519 key the webhook calls (see [Webhook signing key](#webhook-signing-key)). Use the same value on every instance and keep it secret. |
| `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_TOKEN_FILE`, `VAULT_KUBERNETES_ROLE`, `VAULT_KUBERNETES_MOUNT`, `VAULT_NAMESPACE`, `VAULT_TRANSIT_MOUNT` | with `vault-transit` | Where Vault is and how madAuth gets its token: see [Vault and OpenBao](#vault-and-openbao). |
| `ALLOWED_ORIGINS` | yes | Comma-separated origins of your apps, e.g. `https://app.example.com`. Only these may call the server or be redirected back to. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | no | From madAuth before 0.7: imported once into the [providers](#providers) in the store when it has none of that kind, and ignored when it has one; either way the log says to remove them. Google and GitHub are providers now, which admins manage. |
| `DATABASE_URL` | yes | Where the users are stored: `sqlite:<path>`, e.g. `sqlite:/data/madauth.db`, `postgres://<user>:<password>@<host>:5432/<database>` or `postgresql://…` (see [Postgres](#postgres)), `mysql://<user>:<password>@<host>:3306/<database>` or `mariadb://…` (see [MySQL and MariaDB](#mysql-and-mariadb)), `dynamodb:<table>` (see [DynamoDB](#dynamodb)), or, on Cloudflare Workers, `d1:<binding>` (see [Cloudflare D1](#cloudflare-d1)). For other databases pass your own [store adapter](#custom-store-adapter) instead. |
| `DATABASE_MIGRATE` | no | With a Postgres, MySQL or MariaDB `DATABASE_URL`: `true` (default) creates and upgrades madAuth's tables at start, `false` only checks that they are up to date, for a database user that may not change tables. See [Postgres](#postgres) and [MySQL and MariaDB](#mysql-and-mariadb). |
| `INITIAL_ADMIN_EMAIL` | no | Who signs in with this address gets the role `admin`, once the address is proven: confirmed by e-mail, or verified by Google or GitHub. Once per value; see [The first admin](#the-first-admin). |
| `WEBHOOK_URL` | for the e-mail methods | Your [webhook](#webhooks) receiver, which sends the e-mails and can check sign-ups and receive events. Must be https, except `localhost`, `127.0.0.1` and `host.docker.internal`. |
| `WEBHOOK_SECRET` | with `WEBHOOK_URL`, when the key service has no [webhook signing key](#webhook-signing-key) and `WEBHOOK_AUTH` isn't set | A secret shared with the receiver, which signs every webhook call too (`v1`), next to the webhook key's signature (`v1a`): for receivers that check the secret. Run `npx @madauth/server generate-webhook-secret`; your receiver needs the same one. See [Signatures](#signatures). |
| `WEBHOOK_PREVIOUS_SECRET` | no | While you change `WEBHOOK_SECRET`: the secret it had before. Every call is then signed with both, so a receiver that still has the old one accepts the calls too. Remove it once the receiver has the new secret. See [Changing the webhook secret](#changing-the-webhook-secret). |
| `WEBHOOK_AUTH` | no | `aws-iam`: madAuth signs the webhook calls with its AWS role instead of the webhook key and `WEBHOOK_SECRET`, which must not be set then, for a receiver behind a Lambda Function URL with `AWS_IAM` auth. See [AWS IAM](#aws-iam). Not set: the webhook key and `WEBHOOK_SECRET` sign them, whichever there are. |
| `WEBHOOK_EVENTS` | with `WEBHOOK_URL` | Comma-separated [types](#webhooks) your receiver handles; only these are sent. E-mail & password sign-in is on when they include `email.send_verification` and `email.send_password_reset`, the e-mail link when they include `email.send_signin_link`, SMS codes when they include `sms.send_code`, [changing the address](sign-in-methods.md#changing-the-address) when they include `email.send_email_change`, the [sign-in hint](sign-in-methods.md#the-sign-in-hint) when they include `email.send_sign_in_hint`; users are told of an [impersonation](#impersonation) when they include `email.send_impersonated`; e.g. `email.send_verification,email.send_password_reset,email.send_signin_link,email.send_already_registered,email.send_password_reset_no_password,sms.send_code`. |
| `AUTHENTICATOR_ISSUER` | no | The name authenticator apps show next to the account, e.g. `My App`; the browser's passkey dialog shows it too (the WebAuthn relying party's name). Default: the host of the app that asked for the setup, e.g. `app.example.com`. See [Authenticator app](#authenticator-app). |
| `PASSKEY_RP_ID` | no | The domain [passkeys](#passkeys) belong to, e.g. `example.com` so that they work on `app.example.com` and `www.example.com` alike. It must be the host of an app in `ALLOWED_ORIGINS` or a domain above it. Default: the host of the app that adds or uses the passkey, so a passkey works on that host only. Changing it later makes existing passkeys stop working, and locks out the users who sign in with passkeys alone until an admin [resets their sign-in](#resetting-a-users-sign-in) and they sign up again. |
| `API_KEY_SCOPES_URL` | no | Where your app lists the scopes of its API as JSON, which users can give their [API keys](api-keys.md) next to madAuth's own, e.g. `https://app.example.com/api/scopes`. Must be https, except `localhost`, `127.0.0.1` and `host.docker.internal`. madAuth reads it again every five minutes. Without it, keys only have madAuth's scopes, for the admin API. |
| `SESSION_TTL` | no | Lifetime of a session token in seconds: how long your backends accept it. Default `28800` (8 hours). The web library renews it when needed, see [Sessions](#sessions). |
| `SESSION_RENEWAL_TTL` | no | How long a user stays signed in without opening your app, in seconds: a session can be renewed this long after its last renewal. Default `2592000` (30 days). Not less than `SESSION_TTL`. |
| `IMPERSONATION_TTL` | no | How long an [impersonation](#impersonation) lasts, in seconds, from `60` to `3600` (one hour). Default `1800` (30 minutes). |
| `COOKIE_DOMAIN` | no | Cookie domain, e.g. `.example.com`, so backends on sibling subdomains receive the session cookie. By default the cookie belongs to the server's host only. |
| `CLIENT_IP_HEADER` | no | The request header in which the proxy in front of madAuth passes the browser's IP address, e.g. `x-forwarded-for`, `x-real-ip` or `cf-connecting-ip`. Its last entry counts: the one the nearest proxy added, which the browser can't forge. Set it only behind a proxy that sets the header. Default: the address the runtime sees (the socket's on Node and Docker, the source IP on AWS Lambda, `cf-connecting-ip` on Cloudflare Workers; none on Azure Functions, set `x-forwarded-for` there). The address is only shown in the [list of sessions](#seeing-and-ending-sessions). |
| `PORT` | no | Port for the Node / Docker server. Default `8787`. |

A server needs no sign-in method to start. Google and GitHub are [providers](#providers) in the store, which an admin adds, or, before the first admin exists, whoever has the [setup token](#first-setup). The e-mail methods come with a webhook that sends the e-mails: e-mail & password sign-in needs `email.send_verification` and `email.send_password_reset` among its events, the e-mail link needs `email.send_signin_link`, sign-up with the authenticator app alone needs `email.send_verification`. Which configured methods are on, and whether they ask for the authenticator app, admins set while the server runs, see [Sign-in methods](#sign-in-methods).

### Key service

madAuth does everything it needs a key for through a key service ([`key-service.ts`](../packages/server/src/key-service.ts)): it signs the tokens (sessions, renewals and the cookies of a sign-in under way), hashes the e-mail and recovery codes (HMAC-SHA256), encrypts the authenticator secrets and GitHub tokens it must read again, and signs the webhook calls (see [Webhook signing key](#webhook-signing-key)). Whoever has these keys can sign sessions for anyone, so `MADAUTH_KEY_SERVICE` must say where they are; madAuth doesn't start without it:

- **`aws-kms`**: the keys are in AWS KMS and never leave it; madAuth asks KMS to sign, hash and encrypt. Someone who breaks into the server can use the keys only while they are in, never take them away, and every use is logged in CloudTrail. The way to run madAuth in production on AWS; see [AWS KMS](#aws-kms).
- **`vault-transit`**: the same with HashiCorp Vault or OpenBao, for self-hosting without a cloud, on any host; see [Vault and OpenBao](#vault-and-openbao).
- **`local`**: the keys are in the server's memory, made from `MADAUTH_SIGNING_KEY` (see [Signing key](#signing-key)). Whoever can read that memory (a break-in, a core dump, a heap snapshot) can read them; see [Hardening](#hardening). For development, or where no key service is available; madAuth warns about it at every start.

With [`createApp`](#your-own-node-server) you can pass a key service of your own as `keyService`, e.g. for another cloud's key vault.

#### AWS KMS

With `MADAUTH_KEY_SERVICE=aws-kms`, madAuth finds its keys by itself, under aliases named after the host of `MADAUTH_ISSUER` (e.g. `auth-example-com` for `https://auth.example.com`); nothing else is configured:

| Alias | Key |
| --- | --- |
| `alias/madauth/<deployment>/signing` | The ES256 key (`ECC_NIST_P256`) that signs now |
| `alias/madauth/<deployment>/signing/<time>` | Every signing key, by when it was made, e.g. `…/signing/20261017T120000Z`: all of them verify, and `/.well-known/jwks.json` publishes them |
| `alias/madauth/<deployment>/signing-rsa`, `…/signing-rsa/<time>` | The same for the RS256 keys (`RSA_2048`), only in a deployment set up with `--rs256` (see [RS256 ID tokens](#rs256-id-tokens)): they sign the ID tokens of the clients that ask for RS256 |
| `alias/madauth/<deployment>/mac`, `…/mac/<time>` | The same for the HMAC keys (`HMAC_256`) that hash the codes |
| `alias/madauth/<deployment>/webhook`, `…/webhook/<time>` | The same for the Ed25519 keys (`ECC_NIST_EDWARDS25519`) that sign the webhook calls (`v1a`, with `ED25519_SHA_512` and `MessageType` `RAW`): `/.well-known/webhook-keys.json` publishes them. `kms-setup` creates one unless `--no-webhook`; the AWS template for a receiver without AWS IAM (see [Webhook signing key](#webhook-signing-key)) |
| `alias/madauth/<deployment>/encryption` | The symmetric key that encrypts the secrets, bound to their purpose (the encryption context); KMS gives it new material every year by itself and keeps the old to decrypt |

madAuth reads the aliases when it starts and every five minutes after, so a rotation reaches every running instance; it doesn't start when the keys are missing.

**Who creates the keys.** Never the server: whatever can create a key that madAuth trusts could make one its own AWS account may use too, and so forge sessions for anyone, also after the break-in that let it in is over. So the server's role may only *use* the keys of its deployment, which it finds by their aliases, and can't create keys or aliases:

```json
[
  {
    "Effect": "Allow",
    "Action": ["kms:GetPublicKey", "kms:Sign", "kms:GenerateMac", "kms:Encrypt", "kms:Decrypt"],
    "Resource": "*",
    "Condition": { "ForAnyValue:StringLike": { "kms:ResourceAliases": "alias/madauth/<deployment>/*" } }
  },
  { "Effect": "Allow", "Action": "kms:ListAliases", "Resource": "*" }
]
```

The [AWS template](../deploy/aws/README.md) does all of this itself: it creates the keys at the first deploy and rotates them every day with a function of its own, and gives the server's role this policy. Otherwise an admin creates the keys once with their own AWS credentials, which prints this policy for the deployment:

```bash
npx @madauth/server kms-setup --env-file .env
```

**Rotation.** The signing, hash and webhook keys get a successor once a year, through `npx @madauth/server kms-rotate` with an admin's credentials, run every day (e.g. by a scheduled job with a role of its own). A new key is published first, and used from a run at least two hours later, since backends may cache the list of signing keys for an hour. An old signing key is disabled 32 days after its successor began to sign, when the sessions it signed can't be renewed any more (the default `SESSION_RENEWAL_TTL`), and its generation alias is removed, so madAuth stops reading it (the key stays in KMS, disabled); the RS256 keys, where there are any, the same way; an old webhook key a day after its successor began to sign, as receivers check each call within minutes; old hash keys stay, since recovery codes hashed with them may be kept for years. The encryption key KMS rotates in place. A run exits with code 1 when a key or its alias is missing, so a failing scheduled job is noticed. The role that rotates needs `kms:ListAliases`, `kms:CreateKey`, `kms:CreateAlias`, `kms:UpdateAlias`, `kms:DeleteAlias`, `kms:DescribeKey` and `kms:DisableKey`.

**Moving from `local` to `aws-kms`** is a clean cut: `MADAUTH_SIGNING_KEY` must be gone (madAuth refuses to start while it is set), so no key stays in a variable. What the old key made can't be read any more:

- every session ends, and the users sign in again;
- authenticator apps and recovery codes set up before stop working: their users set the app up again, and users whose sign-in asks for the app ask an admin to [reset their sign-in](#resetting-a-users-sign-in);
- the stored GitHub tokens can't be revoked: each is replaced at its user's next sign-in.

Each KMS key costs a monthly fee, also when disabled: three keys, four with the webhook key and one more with the RS256 key, plus one for each rotation of these a year. Every signature, hash and encryption is a KMS request: a sign-in makes a few, and every webhook call one more for its `v1a` signature.

#### Vault and OpenBao

With `MADAUTH_KEY_SERVICE=vault-transit`, the keys are in the [transit engine](https://developer.hashicorp.com/vault/docs/secrets/transit) of HashiCorp Vault or of [OpenBao](https://openbao.org/), its open-source fork; tested with Vault 2.2 and OpenBao 2.7. The variables have the names Vault's own tools use, where those have one, for OpenBao too:

| Variable | Description |
| --- | --- |
| `VAULT_ADDR` | Required: the address, e.g. `https://vault.example.com:8200`. https, or http on localhost only, since madAuth sends its token there. |
| `VAULT_TOKEN` | A token, or one of the next two (exactly one of the three): see step 3 below |
| `VAULT_TOKEN_FILE` | A file with a token that something else keeps valid, e.g. Vault Agent |
| `VAULT_KUBERNETES_ROLE` | The role to log in with through the Kubernetes auth method |
| `VAULT_KUBERNETES_MOUNT` | Where that method is mounted. Default: `kubernetes` |
| `VAULT_NAMESPACE` | The namespace, if you use them |
| `VAULT_TRANSIT_MOUNT` | Where the transit engine is mounted. Default: `transit` |

madAuth finds its keys by their names, after the host of `MADAUTH_ISSUER` with `-` for every other character (e.g. `auth-example-com` for `https://auth.example.com`):

| Key | Type | For |
| --- | --- | --- |
| `madauth-<deployment>-signing` | `ecdsa-p256` | The tokens (ES256) |
| `madauth-<deployment>-mac` | `aes256-gcm96` | Hashing the codes, with the HMAC key every transit key has beside it (the type `hmac` doesn't tell when its versions were made, which the rotation needs) |
| `madauth-<deployment>-encryption` | `aes256-gcm96` | The secrets, bound to their purpose (`associated_data`) |
| `madauth-<deployment>-webhook` | `ed25519` | Optional: the webhook calls (`v1a`), see [Webhook signing key](#webhook-signing-key) |
| `madauth-<deployment>-signing-rsa` | `rsa-2048` | Optional: ID tokens in RS256, see [RS256 ID tokens](#rs256-id-tokens) |

**1. Create the keys**, once, as an admin of Vault (with OpenBao, `bao` instead of `vault`). madAuth doesn't start while a required one is missing, and never creates one itself:

```bash
D=auth-example-com
vault secrets enable transit
vault write transit/keys/madauth-$D-signing type=ecdsa-p256 auto_rotate_period=8760h
vault write transit/keys/madauth-$D-mac type=aes256-gcm96 auto_rotate_period=8760h
vault write transit/keys/madauth-$D-encryption type=aes256-gcm96 auto_rotate_period=8760h
vault write transit/keys/madauth-$D-webhook type=ed25519 auto_rotate_period=8760h
```

Leave `exportable` and `allow_plaintext_backup` off (the default), so nobody can take a key out of Vault; back up Vault's storage instead: without these keys, the stored authenticator apps, recovery codes and provider secrets are of no use.

**2. Give the server this policy**, with your deployment's name, and nothing more. Not `create` on `encrypt`, with which Vault makes a missing key, and no rule with a `*`, which could take in the keys of another deployment:

```hcl
path "transit/keys/madauth-<deployment>-signing" { capabilities = ["read"] }
path "transit/keys/madauth-<deployment>-signing-rsa" { capabilities = ["read"] }
path "transit/keys/madauth-<deployment>-mac" { capabilities = ["read"] }
path "transit/keys/madauth-<deployment>-webhook" { capabilities = ["read"] }
path "transit/keys/madauth-<deployment>-encryption" { capabilities = ["read"] }
path "transit/sign/madauth-<deployment>-signing" { capabilities = ["update"] }
path "transit/sign/madauth-<deployment>-signing-rsa" { capabilities = ["update"] }
path "transit/sign/madauth-<deployment>-webhook" { capabilities = ["update"] }
path "transit/hmac/madauth-<deployment>-mac" { capabilities = ["update"] }
path "transit/encrypt/madauth-<deployment>-encryption" { capabilities = ["update"] }
path "transit/decrypt/madauth-<deployment>-encryption" { capabilities = ["update"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
```

The last two let a `VAULT_TOKEN` be renewed. Someone who breaks into the server can use the keys only while they are in (and their token is valid), never take them away; Vault's audit log has every use.

**3. Give the server a token** with that policy, in one of three ways:

- **On Kubernetes, `VAULT_KUBERNETES_ROLE`**: madAuth logs in with the pod's service account token, so there is no secret to hand out, and again when half of the Vault token's time is over. The role binds the service account to the policy: `vault write auth/kubernetes/role/madauth bound_service_account_names=madauth bound_service_account_namespaces=<namespace> token_policies=madauth token_ttl=1h`.
- **`VAULT_TOKEN_FILE`** with [Vault Agent](https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent) (or OpenBao Agent), which logs in with any auth method (AppRole, a cloud's identity, certificates) and writes the token to a file. madAuth reads the file for every call, so a new token is used at once.
- **`VAULT_TOKEN`**, a [periodic token](https://developer.hashicorp.com/vault/docs/concepts/tokens#periodic-tokens): `vault token create -orphan -policy=madauth -period=768h`. madAuth renews it when less than half of its period is left, but only when it needs Vault: a server without a request for the rest of the period loses it. It is a secret in a variable, so prefer the other two. madAuth warns at the start about a token that can't be renewed.

**A certificate of your own CA:** set Node's `NODE_EXTRA_CA_CERTS=<path of the CA's PEM file>`; `VAULT_CACERT` and `VAULT_SKIP_VERIFY` are not read. madAuth doesn't follow redirects, which would take the token along: with several Vault nodes, use the address of a load balancer (standby nodes forward the requests by default).

**Rotation** needs nothing beside Vault. `auto_rotate_period=8760h` gives each key a new version once a year; `vault write -f transit/keys/<name>/rotate` does at once. madAuth reads the keys when it starts and every five minutes after, and decides by the versions' age:

- A new version is published first, and signs and hashes once it is two hours old, since backends may cache the list of signing keys for an hour. Until then the version before does.
- An old signing version verifies until the sessions it signed can't be renewed any more: `SESSION_RENEWAL_TTL` and a day after the next one began to sign. The RS256 key the same way; an old webhook version a day. madAuth then ignores it, though it stays in Vault.
- Old hash versions stay, since recovery codes may be kept for years.
- The encryption key's new version is used at once, and Vault decrypts with the old ones. A stored secret moves to the new version at its next use.

**After a suspected leak** of a key (not of the server's token, which you revoke), rotate it and take the versions before away; the version that is left is used at once. Then restart every instance of madAuth, which otherwise accepts what the old version signed for up to five more minutes:

```bash
vault write -f transit/keys/madauth-$D-signing/rotate
vault write transit/keys/madauth-$D-signing/config min_decryption_version=<the new version>
```

For the signing key this ends every session, for the hash key the recovery codes, for the encryption key the authenticator apps and provider secrets not used since the rotation. Otherwise leave `min_decryption_version` and `min_encryption_version` as they are.

**When Vault is sealed or can't be reached,** madAuth doesn't start (your orchestrator starts it again). A running server keeps the public keys it has read: it goes on accepting sessions, and so do your backends, but signs nothing, so sign-ins and renewals fail with `500` until Vault is back. A call waits up to five seconds, and one that fails at once (no connection, or `412`, `429`, `502`, `503`, `504`) is tried again once. Run Vault with [high availability](https://developer.hashicorp.com/vault/docs/concepts/ha) and [auto-unseal](https://developer.hashicorp.com/vault/docs/concepts/seal#auto-unseal), close to madAuth: every signature, hash and encryption is one request.

**Moving from `local` (or `aws-kms`) to `vault-transit`** is a clean cut, as [from `local` to `aws-kms`](#aws-kms): `MADAUTH_SIGNING_KEY` must be gone, every session ends, authenticator apps and recovery codes set up before stop working, stored GitHub tokens can't be revoked, and an admin enters the [providers'](#providers) client secrets again. Receivers of the webhook fetch the new public key by themselves.

### Signing key

With `MADAUTH_KEY_SERVICE=local`, `MADAUTH_SIGNING_KEY` holds the keys: the signing key itself, and a hash key and an encryption key per purpose derived from it (HKDF). `init` writes a new key into `.env`. Otherwise, start the server without `MADAUTH_SIGNING_KEY` and the error message contains a freshly generated key to copy. You can also generate one directly:

```bash
npx @madauth/server generate-key
```

With a webhook, the set also holds an Ed25519 key, which signs the webhook calls (`npx @madauth/server generate-key --ed25519`, see [Webhook signing key](#webhook-signing-key)); `init` and the error message write both: `{"keys":[<ES256 key>,<Ed25519 key>]}`.

#### Rotating the signing key

`MADAUTH_SIGNING_KEY` can hold several keys: the first signs, hashes and encrypts, and every listed one still verifies tokens, finds code hashes and decrypts secrets. `/.well-known/jwks.json` publishes all of them, so backends with [`createSessionVerifier`](#verifying-the-session-in-your-backend) accept the tokens of each; they fetch the list again when they meet a key they don't know.

1. **Publish the new key.** Generate one and add it after the current key, which still signs:

   ```bash
   MADAUTH_SIGNING_KEY='{"keys":[<current key>,<new key>]}'
   ```

   Deploy it to every instance and wait an hour: `/.well-known/jwks.json` may be cached that long (`Cache-Control: max-age=3600`), and a backend that hasn't seen the new key would refuse the sessions it signs. (`createSessionVerifier` also fetches the list again when it meets an unknown key, but a cache in between may still answer the old list.)
2. **Let it sign.** Put the new key first and deploy again:

   ```bash
   MADAUTH_SIGNING_KEY='{"keys":[<new key>,<current key>]}'
   ```

   From then on, new sessions and renewals are signed with the new key, and existing ones keep working.
3. **Data moves to the new key when it's used:** an authenticator secret is re-encrypted the next time its user enters a code, a GitHub token is replaced at the next sign-in, new recovery codes are hashed with the new key, and e-mail codes live minutes.
4. **Remove the old key once nothing needs it.** Sessions need it until the last renewal it signed has expired (`SESSION_RENEWAL_TTL`, 30 days by default); removing it earlier signs those users out. Authenticator secrets, GitHub tokens and recovery codes that weren't used since need it as long as they exist: without it, those apps and recovery codes stop working (the log says so) and those GitHub grants can't be revoked. A pass that moves all stored data at once is planned.

After a suspected leak, skip the wait and put the new key alone. Every session ends, the users whose authenticator app hasn't moved yet set it up again, and backends whose cached list lacks the new key refuse the new sessions until they fetch it again.

### RS256 ID tokens

madAuth signs with ES256, also the tokens of the [OpenID Connect provider](#openid-connect-provider). Some relying parties only verify RS256, the algorithm OpenID Connect names as its default; for them a deployment can have an RS256 key besides its ES256 keys, which signs nothing but the ID tokens of the clients an admin set to RS256. Without such a client there is no need for it.

1. **Add the key.** With `MADAUTH_KEY_SERVICE=local`, generate one with `npx @madauth/server generate-key --rs256` and put it into the set of `MADAUTH_SIGNING_KEY`, after the ES256 keys: `{"keys":[<ES256 key>,<RS256 key>]}` (the ES256 keys sign everything else and derive the hash and encryption keys, so at least one of them stays). With `aws-kms`, run `npx @madauth/server kms-setup --rs256`, or set `rs256Signing: true` in the [AWS template](../deploy/aws/README.md): it creates `alias/madauth/<deployment>/signing-rsa` next to the other keys, and the rotation includes it from then on. With `vault-transit`, create the key `madauth-<deployment>-signing-rsa` (`vault write transit/keys/madauth-<deployment>-signing-rsa type=rsa-2048 auto_rotate_period=8760h`); madAuth finds it within five minutes. `/.well-known/jwks.json` publishes the RS256 keys after the ES256 ones, and the discovery document's `id_token_signing_alg_values_supported` lists `RS256` once a key is there.
2. **Set the client to RS256:** `Madauth.admin.updateClient(id, { idTokenAlg: 'RS256' })` (or `addClient({ …, idTokenAlg: 'RS256' })`), OpenID Connect's `id_token_signed_response_alg`. Without an RS256 key in the key service, it is refused with `invalid_client`. The client's ID tokens, also refreshed ones, are signed with the RS256 key from then on; its access tokens and everything else stay ES256. `idTokenAlg: 'ES256'` switches back.

Rotating the RS256 key works like the ES256 keys': in `MADAUTH_SIGNING_KEY`, put the new RS256 key before the old one; the old one can go once the ID tokens it signed have expired (an hour, but a client may keep one as `id_token_hint` for its sign-out, which also takes an expired one it can still verify). With a client set to RS256 whose key was removed (or, in KMS, disabled: the server logs it and runs on without RS256), the token endpoint answers `server_error` before it uses the code up, until the key is back or the client is set to ES256.

### Webhook signing key

The webhook calls are signed with an Ed25519 key of the key service (Standard Webhooks' asymmetric signature `v1a`, see [Signatures](#signatures)). Receivers check them with its public key alone, which madAuth publishes at `/.well-known/webhook-keys.json`: nobody but the key service can sign a call the receiver accepts, and the receiver holds nothing secret. madAuth signs with it whenever the key service has one when the server starts.

- **`MADAUTH_KEY_SERVICE=local`:** an Ed25519 JWK in the set of `MADAUTH_SIGNING_KEY`, after the ES256 keys: `{"keys":[<ES256 key>,<Ed25519 key>]}`. `init` writes one, and the error message for a missing `MADAUTH_SIGNING_KEY` contains one; otherwise generate it with `npx @madauth/server generate-key --ed25519`. It signs nothing else, and nothing is derived from it.
- **`MADAUTH_KEY_SERVICE=aws-kms`:** the KMS key under `alias/madauth/<deployment>/webhook` (`ECC_NIST_EDWARDS25519`), which signs with `ED25519_SHA_512` and `MessageType` `RAW`, so the private key never leaves KMS. `kms-setup` creates it (unless `--no-webhook`), and the [AWS template](../deploy/aws/README.md) does for a webhook receiver without AWS IAM; the server's role needs only the `kms:Sign` and `kms:GetPublicKey` it already has on its deployment's keys. KMS signs Ed25519 only as the message is, at most 4096 bytes of `<id>.<timestamp>.<body>`, so madAuth keeps every call below that (see [The size of a call](#the-size-of-a-call)). Only data stored before those limits (claims over 1024 bytes, see [Claims](#claims)) can still make a longer call: madAuth then sends it with its `v1` signatures alone, if `WEBHOOK_SECRET` is set, and otherwise not at all (logged like a failed call), until the data is changed.
- **`MADAUTH_KEY_SERVICE=vault-transit`:** the key `madauth-<deployment>-webhook` (`ed25519`) in Vault or OpenBao, see [Vault and OpenBao](#vault-and-openbao). Restart madAuth after creating it. There is no limit of 4096 bytes there.
- **Another cloud's key service** (a [key service of your own](#key-service)) implements `webhookKeys()` and `signWebhook()`. Google Cloud KMS signs pure Ed25519 (`EC_SIGN_ED25519`); Azure Key Vault has no Ed25519 keys (only the NIST curves and P-256K), so there the webhook key stays a local one, or the receiver checks `WEBHOOK_SECRET` or AWS IAM instead.

**Several keys.** Every Ed25519 key in the set is published, and the first one signs; each call carries one `v1a` signature, by that key alone. Receivers fetch the list again when a call's signature matches none of the keys they have (`verifyWebhook` does, at most every 30 seconds), so a new key is accepted as soon as it signs. Still, a cache in between (`Cache-Control: max-age=300`) may answer the old list for five minutes, so rotate in two steps:

1. **Publish the new key.** Add it after the current one, which still signs: `{"keys":[<ES256 key>,<current Ed25519 key>,<new Ed25519 key>]}`, deploy it to every instance and wait five minutes.
2. **Let it sign.** Put it before the old one, deploy again, and remove the old one once the calls it signed are checked: a few minutes, `verifyWebhook` takes calls up to five minutes old.

After a suspected leak, put the new key alone; receivers fetch the list again at the first call it signs. In KMS and in Vault, the rotation does this by itself once a year (see [AWS KMS](#aws-kms), [Vault and OpenBao](#vault-and-openbao)).

## Providers

Google, GitHub, [Microsoft](#microsoft-setup), [Apple](#apple-setup), [Facebook](#facebook-setup), [X](#x-setup) and [OpenID Connect](#openid-connect-provider-setup) sign-in, with the presets [GitLab](#gitlab-setup), [LinkedIn](#linkedin-setup) and [Slack](#slack-setup), are providers: madAuth keeps them in its store, as the setting `providers`, and admins add, change and remove them through the admin API while the server runs, for every instance at once. A provider's client secret is encrypted by the [key service](#key-service), so the store alone doesn't reveal it, and the admin API never answers it, only whether one is set.

- **Add one** with `Madauth.admin.addProvider({ kind: 'google', clientId, clientSecret })` or `{ kind: 'github', clientId, clientSecret }` (`POST /auth/admin/providers/add`). Google and GitHub exist once each, with the kind as the id. Google's client secret is optional: without it, Google signs in with One Tap / FedCM only (`GoogleFedcm`), with it, also with the redirect flow (`GoogleRedirect`). GitHub needs it: it only has the redirect flow.
- **Microsoft** exists once too, with the id `microsoft`: `{ kind: 'microsoft', clientId, clientSecret, tenant }`, where `tenant` says whose accounts sign in (`common`, `organizations`, `consumers` or one tenant's id), see [Microsoft setup](#microsoft-setup).
- **Apple** exists once, with the id `apple`: `{ kind: 'apple', clientId, clientSecret, teamId, keyId, bundleIds? }`, where `clientId` is the Services ID, `clientSecret` the text of the `.p8` key file, `teamId` and `keyId` the Team ID and Key ID that go with it, and `bundleIds` the App IDs of the native apps that sign in with the identity token (separated by spaces), see [Apple setup](#apple-setup).
- **Facebook** and **X** exist once each, with their kind as the id: `{ kind: 'facebook', clientId, clientSecret }` (the Meta app's App ID and App Secret) and `{ kind: 'x', clientId, clientSecret }` (the X app's OAuth 2.0 Client ID and Client Secret), see [Facebook setup](#facebook-setup) and [X setup](#x-setup).
- **Or an OpenID Connect provider**, as many as needed, each with an id of its own that becomes its method's: `{ kind: 'oidc', id: 'okta', name: 'Okta', issuer: 'https://example.okta.com', clientId, clientSecret }`, optionally with `scopes` and `trustEmail`, see [OpenID Connect provider setup](#openid-connect-provider-setup). With `domains` it is an [enterprise connection](#enterprise-connections).
- **A preset** of the OpenID Connect providers knows the issuer, the name, the button's logo and how the provider departs from the generic flow: `{ kind: 'oidc', preset: 'gitlab' | 'linkedin' | 'slack', clientId, clientSecret }`. The id is the preset's unless one is given (a second GitLab), and so is the name; only GitLab takes another `issuer`, a self-hosted instance's. See [GitLab setup](#gitlab-setup), [LinkedIn setup](#linkedin-setup) and [Slack setup](#slack-setup).
- **It is off until switched on** in the [sign-in settings](#sign-in-methods), with its own policy for a second factor. On a server whose settings were never saved, the methods that are on are saved as they are first, so adding a provider switches nothing else on or off.
- **The sign-in dialog shows its button by itself.** `GET /auth/config` lists the providers that are on, with their names, and the button says "Continue with <name>". GitHub's, Google's redirect, Microsoft's, Apple's, Facebook's, X's and the OpenID Connect providers' buttons appear whether or not the app passes `new GitHub()` or `new GoogleRedirect()`; a custom screen renders any of them with `Madauth.provider(id)`. Google's One Tap the app passes itself (`new GoogleFedcm()`), since it loads Google's script and prompts.
- **The answer gives the callback URL** to register at the provider: `<MADAUTH_ISSUER>/auth/providers/<id>/callback`. Before adding one, `listProviders()` answers its start as `callbackBase`, since most providers want the callback URL before they give out the client ID.
- **Change one** with `updateProvider(id, { name, clientId, clientSecret })`, each optional, an OpenID Connect provider's `scopes` and `trustEmail`, an enterprise connection's `domains` and `signUp`, Microsoft's `tenant`, and Apple's `teamId`, `keyId` and `bundleIds`; `clientSecret: null` removes Google's. The kind, the id, an OpenID Connect provider's issuer and its preset don't change: its accounts belong to it.
- **Remove one** with `removeProvider(id)`. Its users' accounts stay, so adding it again brings their sign-ins back; the answer's `usersWithoutSignIn` says how many users have no other way in meanwhile. It goes out of the [sign-in settings](#sign-in-methods) as well: added again, it is off until switched on, like a new provider. An OpenID Connect provider's id comes back only with its issuer (see below).

**In the admin dialog:** `Madauth.showAdminDialog()` does all of this in madAuth's dialog. It lists the providers with their state ("On, second factor optional" / "Off"), adds one (Google, GitHub, Microsoft with whose accounts sign in, Apple, Facebook, X, GitLab, LinkedIn, Slack, an OpenID Connect provider, or an [enterprise connection](#enterprise-connections), showing the callback URL to register as the id is typed), changes one, switches it on or off with its second-factor policy in the same form (with `setMethod`, which changes only that provider's entry), and removes one after a confirmation that says how many users sign in with it alone. It asks the admin to sign in again when a change needs it. For a user without the role `admin`, or nobody signed in, it resolves to `forbidden` or `no_session` and doesn't open.

Changing providers takes an admin's session (no API key) with a sign-in within the last two minutes, like every [sensitive change](sign-in-methods.md#only-within-two-minutes-of-signing-in). Listing them (`listProviders()`, `POST /auth/admin/providers/list`) and a dry run of a removal (`removeProvider(id, { dryRun: true })`, which only counts the users who sign in with nothing else) also work with an API key with the scope `madauth:providers:read`. Each change sends `provider.added`, `provider.changed` or `provider.removed` to the webhook (opt in with `WEBHOOK_EVENTS`), with the admin's address as `by`.

Code: [`providers.ts`](../packages/server/src/providers.ts).

### First setup

A new deployment has no admin, so nobody could sign in to add the first provider. While no admin exists, the server prints a setup token in its log at every start:

```
[madauth] No admin yet. This setup token configures the sign-in providers and settings until the first admin exists: send it as "Authorization: Bearer madauth_setup_…" to POST /auth/admin/providers/* and /auth/admin/settings/*, then sign in as you@example.com (INITIAL_ADMIN_EMAIL), which makes you the first admin and ends the setup.
```

With it, add a provider and switch it on (`methods` lists every method that is on, see [Sign-in methods](#sign-in-methods)):

```bash
curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
  -H 'Content-Type: application/json' -d '{"kind":"google","clientId":"…apps.googleusercontent.com","clientSecret":"…"}'
```

```bash
curl -X POST https://app.example.com/auth/admin/settings/set -H 'Authorization: Bearer madauth_setup_…' \
  -H 'Content-Type: application/json' -d '{"methods":{"google":{"allowAsSignInMethod":true,"secondFactor":"none"}}}'
```

Then sign in with the address in `INITIAL_ADMIN_EMAIL`, which makes you the first admin (see [The first admin](#the-first-admin)).

- The token works on the provider and settings calls of the admin API only, not on users, claims, API keys or resets, and needs no recent sign-in. Its changes have `by: null` and `bySetupToken: true` in their webhook events.
- It is computed with the key service's hash key, so every instance prints the same one and nothing is stored; it changes when that key is rotated.
- The setup closes for good, recorded in the setting `setup`, once the first admin exists: `INITIAL_ADMIN_EMAIL` was applied, an admin used the admin API, or, on a deployment from before 0.7, a user with the role `admin` is in the store. Then the token stops working and isn't printed any more.
- Whoever can read the server's log during the setup can configure a provider, so keep the setup short: sign in as the first admin right after adding the provider.

Code: [`setup.ts`](../packages/server/src/setup.ts).

### Google Cloud Console setup

1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials) and create an **OAuth client ID** of type **Web application**.
2. Under **Authorized JavaScript origins**, add every origin your app runs on (e.g. `https://app.example.com`, and `http://localhost:3000` plus `http://localhost` for development). The FedCM / One Tap flow needs only this.
3. For the redirect flow, add `<MADAUTH_ISSUER>/auth/providers/google/callback` under **Authorized redirect URIs**, and give the provider the client secret.
4. Add the provider with the client ID (see [Providers](#providers)).

### GitHub OAuth App setup

1. Open [GitHub → Settings → Developer settings → OAuth Apps](https://github.com/settings/developers) and register a **New OAuth App** (an OAuth App, not a GitHub App: madAuth only needs to know who signs in).
2. Set the **Homepage URL** to your app and a **Redirect URI** of `<MADAUTH_ISSUER>/auth/providers/github/callback`, e.g. `https://app.example.com/auth/providers/github/callback` (an OAuth App takes up to ten, so one app can serve `http://localhost:3000/auth/providers/github/callback` for development as well; a production app of its own keeps the secrets apart). Leave **Allow wildcard matching** and **Enable Device Flow** off.
3. Untick **Expire user access tokens**, which GitHub ticks by default: madAuth keeps the token to revoke the app's authorization when a user deletes their account, and an expiring token (eight hours) could not do that any more.
4. Generate a client secret and add the provider with the client ID and the secret (see [Providers](#providers)). Both are needed: GitHub only has the server-side redirect flow, in which the server exchanges the code.

Users are asked to grant the scope `user:email`, which lets madAuth read their e-mail addresses: it takes the primary one if GitHub has verified it, else another verified one, and refuses an account without one (`email_unverified`). The public address on the profile is not used. The access token is kept on the user's account, encrypted like the authenticator secrets, for one thing: revoking the OAuth App's authorization when the user deletes their account. See [GitHub security](github-security.md).

### Microsoft setup

Microsoft sign-in takes personal Microsoft accounts and work or school accounts of Microsoft Entra ID, through an app registration in Entra, of which madAuth is a confidential client. See [Microsoft security](microsoft-security.md).

1. Open the [Microsoft Entra admin center → App registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade) and choose **New registration**. A personal Microsoft account can make one too.
2. Under **Supported account types**, choose whose accounts sign in; the provider's `tenant` must say the same:

   | Supported account types | `tenant` |
   | --- | --- |
   | Any Entra ID Tenant + Personal Microsoft accounts | `common` |
   | Multiple Entra ID tenants | `organizations` |
   | Personal accounts only | `consumers` |
   | Single tenant only | the **Directory (tenant) ID** from the app's overview |

3. Under **Redirect URI**, choose the platform **Web** and enter `<MADAUTH_ISSUER>/auth/providers/microsoft/callback`, e.g. `https://app.example.com/auth/providers/microsoft/callback` (add `http://localhost:8787/auth/providers/microsoft/callback` under **Authentication** for development).
4. Under **Token configuration → Add optional claim**, choose the token type **ID** and the claims `email` and `xms_edov` (and allow the Microsoft Graph permission `email` it asks for). With `xms_edov`, an Entra account's address whose domain's owner the organization verified signs in at once; others, and every personal account's (Microsoft sends `xms_edov` for Entra accounts only), are confirmed by e-mail once.
5. Under **Certificates & secrets**, make a **New client secret** and copy its **Value** (not its Secret ID). Entra lets it live two years at most: set a new one with `updateProvider('microsoft', { clientSecret })` before it expires.
6. Add the provider with the **Application (client) ID** from the overview, the secret and the tenant (see [Providers](#providers)), and switch it on with the id `microsoft`:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' \
     -d '{"kind":"microsoft","clientId":"…","clientSecret":"…","tenant":"common"}'
   ```

madAuth asks for `openid email profile`. The account is the user's tenant and object id (`microsoft:<tid>:<oid>`), so `tenant` can change later without losing anyone. Users of another organization agree to the app at their first sign-in; their organization may require its admin's approval for apps from outside it.

### Apple setup

Sign in with Apple takes Apple IDs, on the web through Apple's redirect flow and in iOS and macOS apps through the identity token the app gets from Apple's own sheet. It needs a paid Apple Developer Program membership. See [Apple security](apple-security.md), and Apple's [guide to Sign in with Apple on other platforms](https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms).

1. In the [developer portal](https://developer.apple.com/account/resources/identifiers/list), under **Identifiers**, register an **App ID** for your app (or use the one it has) with the capability **Sign in with Apple**. A web-only app registers one as well: Apple ties the rest to it.
2. Register a **Services ID** (Identifiers → the `+` → Services IDs), e.g. `com.example.app.web`: this is the provider's `clientId`. Enable **Sign in with Apple** on it, choose the App ID as its primary App ID, and under **Website URLs** enter your madAuth server's domain (e.g. `auth.example.com`) and the return URL `<MADAUTH_ISSUER>/auth/providers/apple/callback`, e.g. `https://auth.example.com/auth/providers/apple/callback`. Apple takes https only, and no `localhost`: test with a public development server, or a tunnel to your computer.
3. Under **Keys**, register a key with **Sign in with Apple** enabled, tied to the App ID, and download it: the `.p8` file, which Apple gives out once. Its **Key ID** is the provider's `keyId`; the **Team ID** at the top right of the portal is its `teamId`.
4. For users who hide their address (Hide My Email), register your sending domain and addresses under **Services → Sign in with Apple for Email Communication**, or the e-mails madAuth's webhook sends to their relay addresses never arrive.
5. Add the provider with the Services ID, the key file's text (as it is, with its line breaks; `\n` written out works too), the Team ID and the Key ID, and the App IDs of your native apps if any, and switch it on with the id `apple`:

   ```bash
   curl -X POST https://auth.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' \
     -d "{\"kind\":\"apple\",\"clientId\":\"com.example.app.web\",\"teamId\":\"TEAM123456\",\"keyId\":\"KEY1234567\",\"bundleIds\":\"com.example.app\",\"clientSecret\":\"$(cat AuthKey_KEY1234567.p8)\"}"
   ```

madAuth asks for `name email` (Apple's scopes), signs a client secret from the key for each call to Apple (nothing to renew), and knows the user by Apple's `sub` (`apple:<sub>`), the same across the team's apps and Services IDs. The name comes only with the first sign-in; a hidden address is a relay address, which madAuth takes as the user's. Removing Apple from the methods, deleting the account or the user, or resetting the sign-in gives the authorization back to Apple with the refresh token kept from the last sign-in (App Store Review Guideline 5.1.1 (v)).

**Native apps:** an iOS or macOS app shows Apple's sheet itself (`ASAuthorizationAppleIDProvider`; in Capacitor e.g. [`@capacitor-community/apple-sign-in`](https://github.com/capacitor-community/apple-sign-in)) and hands the identity token to madAuth: with a cookie session, `Madauth.apple.nonce()` and `Madauth.apple.signIn({ credential, name, authorizationCode })` (see [Custom UI](custom-ui.md#apple-madauthapple)), or with tokens, the [token exchange](#native-apps). The token's audience is the app's App ID (bundle identifier): list it in the provider's `bundleIds`, or the token is refused. Pass the nonce madAuth gives as it is (not hashed); pass `fullName` and `authorizationCode` from Apple's credential along, since the name comes once and the code is what lets madAuth give the authorization back later.

### Facebook setup

Facebook sign-in is Facebook Login's redirect flow ("manually build a login flow"), of which madAuth is a confidential client with the App Secret, and the Graph API (`v26.0`) for the account. See [Facebook security](facebook-security.md).

1. At [Meta for Developers → My Apps](https://developers.facebook.com/apps), create an app with the use case **Authenticate and request data from users with Facebook Login**.
2. Under **Facebook Login → Settings**, enter `<MADAUTH_ISSUER>/auth/providers/facebook/callback` under **Valid OAuth Redirect URIs**, e.g. `https://app.example.com/auth/providers/facebook/callback`. Leave **Login with the JavaScript SDK** off. Facebook takes https only; it lets `localhost` through while the app is in development mode.
3. Under **App settings → Basic**, give a **Privacy Policy URL** and a **User data deletion** URL (instructions how to delete one's account, e.g. your account page, which calls `Madauth.deleteAccount()`): an app goes live only with both. Copy the **App ID** and the **App Secret**.
4. Add the provider and switch it on with the id `facebook`:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' -d '{"kind":"facebook","clientId":"<App ID>","clientSecret":"<App Secret>"}'
   ```

5. Switch the app to **Live** in the app dashboard: in development mode, only the app's own developers and testers can sign in.

madAuth asks for the permissions `email` and `public_profile`, which need no app review. **Facebook's address is not trusted:** Facebook's documentation doesn't say it is confirmed, so it is confirmed by e-mail once, at the first sign-in, before it signs anyone up; an account without one (made with a phone number) types it. The account is Facebook's app-scoped user id (`facebook:<id>`), the same for this app only: a new Meta app gives every user another id, so keep the app. madAuth sends `appsecret_proof` with every Graph call, so **Require App Secret** in the app's advanced settings can be on. The session gets no picture: Facebook's picture links expire within days.

### X setup

X sign-in is X's OAuth 2.0 authorization-code flow with PKCE, of which madAuth is a confidential client, and the X API v2 for the account. See [X security](x-security.md).

1. In the [X Developer Console](https://developer.x.com/en/portal/dashboard), open your app (a project's app; the Free tier will do) and choose **User authentication settings → Set up**.
2. Choose the **App permissions** **Read**, turn on **Request email from users** (it needs your app's **Privacy policy** and **Terms of service** URLs), and choose the **Type of App** **Web App, Automated App or Bot**: a confidential client, which gets a Client Secret.
3. Enter `<MADAUTH_ISSUER>/auth/providers/x/callback` as **Callback URI / Redirect URL**, e.g. `https://app.example.com/auth/providers/x/callback`, and your app as **Website URL**. X matches the callback exactly; for development it takes `http://127.0.0.1:8787/auth/providers/x/callback`, not `localhost`.
4. Copy the **OAuth 2.0 Client ID and Client Secret** (not the API Key and Secret of OAuth 1.0a), add the provider and switch it on with the id `x`:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' -d '{"kind":"x","clientId":"<OAuth 2.0 Client ID>","clientSecret":"<Client Secret>"}'
   ```

madAuth asks for the scopes `tweet.read users.read users.email` (X requires `tweet.read` with `users.read`) and reads the account from `GET /2/users/me`. **X's address is trusted when X sends it:** `confirmed_email` is the address X has confirmed; without it (an account made with a phone number, or an app without **Request email from users**) the user types one and its confirmation e-mail proves it. The account is X's numeric user id (`x:<id>`), which stays when the user changes their @username; the name is the display name, else the username.

### OpenID Connect provider setup

Any provider that speaks OpenID Connect with a discovery document signs in through the kind `oidc`: Keycloak, Okta, Auth0, Authentik, Zitadel, a company's own identity provider. GitLab, LinkedIn and Slack have [presets](#gitlab-setup), which fill in the issuer and the button's logo. madAuth is a confidential client of it, with the authorization-code flow.

1. Register a web application (a confidential client, with a client secret) at the provider, with the redirect URI `<MADAUTH_ISSUER>/auth/providers/<id>/callback`, where `<id>` is the id you will give the provider, e.g. `https://app.example.com/auth/providers/okta/callback`. It needs the scopes `openid`, `email` and `profile`.
2. Add it (see [Providers](#providers)):

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' \
     -d '{"kind":"oidc","id":"okta","name":"Okta","issuer":"https://example.okta.com","clientId":"…","clientSecret":"…"}'
   ```

   - `id`: 2 to 32 lowercase letters, digits and dashes, starting with a letter. It is the provider's method in the [settings](#sign-in-methods), in `amr` and in the webhooks' `method`, and part of the callback URL. madAuth's own methods' ids (`password`, `authenticator`, `email-link`, `passkey`, `sms`, `totp`, `google`, `github`, `microsoft`, `apple`, `facebook`, `x`) are taken.
   - `name`: what the button says, "Continue with <name>", and what the dialog calls it.
   - `issuer`: exactly as the provider's discovery document (`<issuer>/.well-known/openid-configuration`) names it, with its trailing slash if it has one. https, or http on `localhost` for development. It can't change later: the accounts belong to it. The id stays bound to the issuer for good, also after the provider is removed (the setting `provider-issuers`), since another issuer's users would sign in to its accounts by their `sub`: adding the id with another issuer is refused (`invalid_provider`), so a provider at another issuer takes another id.
   - `scopes` (optional): more scopes to ask for, separated by spaces, e.g. `"read_user"`; `openid email profile` are always asked for.
   - `trustEmail` (optional, default `false`): see below.
3. Switch it on in the [sign-in settings](#sign-in-methods) with its id, e.g. `{"methods":{"okta":{"allowAsSignInMethod":true,"secondFactor":"none"}}}`. The settings refuse an id that is no provider of the server.

How madAuth signs in with it:

- **Discovery:** when the provider is added, the server reads its discovery document and refuses the provider (`invalid_provider`) when it can't be read, names another issuer, or lacks an https authorization, token or keys endpoint. Each instance keeps the endpoints for an hour.
- **The flow:** the authorization request has a `state`, a `nonce` and PKCE (`S256`). The code exchange authenticates with the client secret as HTTP Basic (`client_secret_basic`), or in the form (`client_secret_post`) when the provider supports only that.
- **The ID token** must be signed with one of the provider's published keys (`jwks_uri`), with an asymmetric algorithm (RS, PS, ES or EdDSA; never HS256 or `none`), by the issuer, for the client ID (`azp`, required with several audiences, must be the client ID whenever it is there), unexpired, with the sign-in's `nonce` and a `sub`.
- **The callback's `iss`** ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) must be the provider's issuer when it is there, and must be there when the discovery document has `authorization_response_iss_parameter_supported`; otherwise `verification_failed`.
- **The address** comes from the ID token, or, when it has none, from the provider's userinfo endpoint (whose answer must be JSON, not signed, and about the same `sub`). It counts as verified when the same claims say `email_verified: true` (or `"true"`), or with `trustEmail: true`: only for a provider whose addresses its operator verifies, such as a company's own. At gitlab.com, LinkedIn (`https://www.linkedin.com/oauth`) and Slack (`https://slack.com`) `trustEmail: true` is refused (`invalid_provider`), with a preset or without, since anyone signs up there; one stored by 0.7.5 reads as `false`.
- **An address the provider doesn't vouch for** is confirmed by e-mail once, before it signs anyone up, since whoever controls the provider's account may not own it. The callback creates the sign-up with the provider's account and an unconfirmed address, sends the confirmation e-mail (`email.send_verification`, the link and the code, as for a password), and sends the browser back with `#madauth_next=email-confirmation&madauth_email=<the address, masked>&madauth_method=<id>`; madAuth's dialog then asks for the code. A short-lived cookie (`madauth_confirmation`, HttpOnly, only sent to `/auth/email`) says whose sign-up it is, so the code goes without the address; the link works in any browser. Once confirmed, the session's `amr` and the webhooks' `method` are the provider's id, and the account signs in at once from then on. Until then it signs nobody in, and another sign-up for the address (a password, an e-mail link, another provider) drops it, as an unconfirmed password goes. An address that signs in another way is refused (`other_method`) before anything is sent. A server whose webhook sends no e-mails refuses such an address (`email_unverified`).
- **Confirmed by the provider later** (it now says `email_verified`, or an admin set `trustEmail`), a sign-up that waited for its address is confirmed at its next sign-in.
- **A provider that tells no address** (neither the ID token nor userinfo has one): the user types one, and its confirmation e-mail proves it. The callback signs in a returning account at once; otherwise it keeps the account in a short-lived cookie (`madauth_pending_account`, HttpOnly, only sent to `/auth/providers/<id>`) and sends the browser back with `#madauth_next=email-address&madauth_method=<id>`. madAuth's dialog then asks for the address, filled in with the ID token's `preferred_username` when that looks like one (`GET /auth/providers/<id>/address`), and sends it (`POST /auth/providers/<id>/address`), which answers the same for every address, as a password sign-up does. See [Microsoft security](microsoft-security.md#an-account-without-an-address). A server whose webhook sends no e-mails refuses such an account (`email_unverified`).
- **The account** is the provider's `sub` (`oidc:<id>:<sub>`), not the address: a user whose address changes at the provider keeps their account. An address that signs in another way is refused (`other_method`), as with Google and GitHub, see [Several sign-in methods](sign-in-methods.md). A signed-in user adds the provider to their methods with its button's `purpose: 'link'`, whatever its address: the account signs them in by its `sub`, and the address is only noted.

### GitLab setup

GitLab sign-in is the preset `gitlab` of the OpenID Connect providers: the [generic flow](#openid-connect-provider-setup), unchanged, with GitLab's tanuki on the button, on gitlab.com or a self-hosted GitLab. See [GitLab security](gitlab-security.md).

1. Register an application in GitLab: for yourself under **Edit profile → Applications**, for a group under the group's **Settings → Applications**, or, on your own instance, for everyone under **Admin → Applications**. Give it a name, the **Redirect URI** `<MADAUTH_ISSUER>/auth/providers/gitlab/callback` (with the id you give it, e.g. `…/gitlab-corp/callback`), leave **Confidential** ticked, and tick the scopes `openid`, `profile` and `email`.
2. Add the provider with the **Application ID** and the **Secret**, and switch it on with its id:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' -d '{"kind":"oidc","preset":"gitlab","clientId":"<Application ID>","clientSecret":"<Secret>"}'
   ```

   For a self-hosted GitLab, add its address as the issuer (its external URL, as `<issuer>/.well-known/openid-configuration` names it), and another id and name if you have gitlab.com too: `{"kind":"oidc","preset":"gitlab","id":"gitlab-corp","name":"Corp GitLab","issuer":"https://gitlab.example.com",…}`.

**GitLab's address is trusted when GitLab says it is verified** (`email_verified`), as for any OpenID Connect provider; one it doesn't verify is confirmed by e-mail once, and an account whose address GitLab doesn't give (GitLab may leave it out unless the user has a public address) types one. On your own instance, `trustEmail: true` trusts every address, if your GitLab's admins verify them; for gitlab.com, LinkedIn and Slack it is refused (`invalid_provider`), with the preset or as a plain OpenID Connect provider, since anyone signs up there. The account is GitLab's user id at that issuer (`oidc:<id>:<sub>`).

### LinkedIn setup

LinkedIn sign-in is the preset `linkedin` of the OpenID Connect providers: "Sign In with LinkedIn using OpenID Connect", with LinkedIn's issuer `https://www.linkedin.com/oauth`. Where LinkedIn departs from the generic flow, the preset follows it: no PKCE (LinkedIn has it for native apps only), the client secret in the form (`client_secret_post`), and an ID token without the `nonce`, which LinkedIn doesn't return. See [LinkedIn security](linkedin-security.md).

1. At [LinkedIn Developers → My apps](https://www.linkedin.com/developers/apps), create an app (it needs a LinkedIn company page), and under **Products** request **Sign In with LinkedIn using OpenID Connect**.
2. Under **Auth**, add `<MADAUTH_ISSUER>/auth/providers/linkedin/callback` under **Authorized redirect URLs for your app**, and copy the **Client ID** and the **Primary Client Secret**.
3. Add the provider and switch it on with the id `linkedin`:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' -d '{"kind":"oidc","preset":"linkedin","clientId":"<Client ID>","clientSecret":"<Client Secret>"}'
   ```

**LinkedIn's address is trusted when LinkedIn says it is verified** (`email_verified`, which LinkedIn may leave out); otherwise it is confirmed by e-mail once, and an account without an address types one. The account is LinkedIn's `sub` (`oidc:linkedin:<sub>`), which is pairwise: a new LinkedIn app gives every user another one, so keep the app.

### Slack setup

Slack sign-in is the preset `slack` of the OpenID Connect providers: "Sign in with Slack", with Slack's issuer `https://slack.com`, without PKCE: Slack's PKCE setting makes an app a public client for good, and madAuth is a confidential one, with the client secret, the state and the nonce. See [Slack security](slack-security.md).

1. At [Slack API → Your Apps](https://api.slack.com/apps), create an app (from scratch) in your workspace. Leave **PKCE** under **OAuth & Permissions** off.
2. Under **OAuth & Permissions → Redirect URLs**, add `<MADAUTH_ISSUER>/auth/providers/slack/callback`; under **User Token Scopes**, add `openid`, `email` and `profile`. Under **Manage Distribution**, distribute the app if people of other workspaces sign in.
3. Copy the **Client ID** and the **Client Secret** from **Basic Information**, add the provider and switch it on with the id `slack`:

   ```bash
   curl -X POST https://app.example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' \
     -H 'Content-Type: application/json' -d '{"kind":"oidc","preset":"slack","clientId":"<Client ID>","clientSecret":"<Client Secret>"}'
   ```

**Slack's address is trusted when Slack says it is verified** (`email_verified`); otherwise it is confirmed by e-mail once. The account is Slack's `sub` (`oidc:slack:<sub>`), one per workspace membership: the same person in two workspaces is two accounts.

## E-mail & password sign-in

Set `WEBHOOK_URL`, a [webhook signing key](#webhook-signing-key) or `WEBHOOK_SECRET` (or `WEBHOOK_AUTH`, see [AWS IAM](#aws-iam)) and `WEBHOOK_EVENTS` with `email.send_verification` and `email.send_password_reset` among the events: e-mail & password sign-in is on exactly when your webhook sends those e-mails. The users are in `DATABASE_URL`: with `sqlite:<path>` in that SQLite file (with Docker, keep it on a volume; the `docker-compose.yml` does this), with `postgres://…` in a [Postgres database](#postgres), with `mysql://…` in a [MySQL or MariaDB database](#mysql-and-mariadb), with `dynamodb:<table>` in a [DynamoDB table](#dynamodb).

madAuth does not send e-mails itself: it hands each one to your [webhook](#webhooks) receiver. There are three: the address confirmation, the password reset, and a note to the owner when someone tries to sign up with an address that already has an account. The confirmation and reset e-mails contain a link to the app page that asked for them (its origin must be in `ALLOWED_ORIGINS`) and a 6-digit code, for when the e-mail is read on another device.

Ready-made receivers are in the [madAuth-webhooks](https://github.com/inouiw/madAuth-webhooks) repository:
- [`dev-receiver`](https://github.com/inouiw/madAuth-webhooks/tree/main/dev-receiver) prints the e-mails in the terminal, for development.
- [`aws-ses-mailer`](https://github.com/inouiw/madAuth-webhooks/tree/main/aws-ses-mailer) sends them with Amazon SES from an AWS Lambda function, with a step-by-step AWS setup. It sends the [SMS codes](#sms-codes) with Amazon SNS too.
- [`sendgrid-postmark-mailer`](https://github.com/inouiw/madAuth-webhooks/tree/main/sendgrid-postmark-mailer) sends them with SendGrid or Postmark, as a small Node.js server.
- [`twilio-sms`](https://github.com/inouiw/madAuth-webhooks/tree/main/twilio-sms) sends the SMS codes with Twilio, as a small Node.js server in front of the receiver that sends the e-mails: it passes every other call on to that one.

Brute-force protection is per account. Limit requests per IP address in your reverse proxy, load balancer or WAF as well. See [Password security](password-security.md) for all rules.

### DynamoDB

On AWS, and always on AWS Lambda, store the users in a DynamoDB table. madAuth keeps all its records in one table.

1. Create the table, with the partition key `pk` and the sort key `sk`, both strings:

   ```bash
   aws dynamodb create-table --table-name madauth \
     --attribute-definitions AttributeName=pk,AttributeType=S AttributeName=sk,AttributeType=S \
     --key-schema AttributeName=pk,KeyType=HASH AttributeName=sk,KeyType=RANGE \
     --billing-mode PAY_PER_REQUEST
   ```

2. Set `DATABASE_URL=dynamodb:madauth` on the server.
3. Allow the server these actions on the table: `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:DeleteItem`, `dynamodb:TransactWriteItems`, and `dynamodb:Scan` for [searching users](#searching-users). On Lambda, add them to the function's role.

The region and the credentials come from the environment, as for every AWS SDK: on Lambda from the function itself, elsewhere e.g. from `AWS_REGION` and `aws configure`.

The adapter needs the `@aws-sdk/client-dynamodb` package. AWS Lambda's Node.js runtimes and the madAuth Docker image contain it. Anywhere else, install it next to madAuth:

```bash
npm install @aws-sdk/client-dynamodb
```

In your own entry file, create the adapter yourself, e.g. to pass a configured client:

```ts
import { createHandler } from '@madauth/server/lambda';
import { createDynamoDbAdapter } from '@madauth/server/dynamodb';

export const handler = createHandler({ store: createDynamoDbAdapter({ tableName: 'madauth' }) });
```

How the records are stored: each record is one item (`pk` = `r|<model>|<id>`), with one more item per unique value (`u|user|emailNormalized|<address>`) and per indexed value (`i|account|userId|<id>`). A record and these items are always written in one transaction, and every read is strongly consistent, so the table needs no secondary index.

**Expired sessions.** A [session's](#seeing-and-ending-sessions) items carry the attribute `ttl`, when the session expires (in seconds since 1970). Turn on DynamoDB's TTL for it, so DynamoDB deletes them, for free; without it they stay in the table (madAuth never reads an expired session as valid, and deletes a user's expired ones at their next sign-in). The [AWS template](../deploy/aws/README.md) turns it on.

```bash
aws dynamodb update-time-to-live --table-name madauth --time-to-live-specification Enabled=true,AttributeName=ttl
```

### Postgres

Store the users in PostgreSQL with `DATABASE_URL=postgres://<user>:<password>@<host>:5432/<database>`; `postgresql://` works as well, so the `uri` that e.g. CloudNativePG puts in its `<cluster>-app` Secret can be passed on unchanged. The madAuth Docker image and the Lambda and Azure bundles contain the driver; with madAuth from npm, install it next to it:

```bash
npm install pg
```

**The tables create themselves.** At start, madAuth creates its tables (`madauth_user`, `madauth_account`, …, see [Custom store adapter](#custom-store-adapter)) in an empty database and upgrades those of an older madAuth, in one transaction. The schema version they have is in the table `madauth_schema`. An advisory lock makes instances that start at the same time take turns: one creates or upgrades the tables, the others wait and find them done. A database that a newer madAuth has upgraded is refused, as is one that has madAuth's tables but no `madauth_schema` (the error says how to record their version). The tables go into the first schema of the user's `search_path`; to choose another, add `?options=-c%20search_path%3D<schema>` to the URL. The database user needs to create tables there (`CREATE` on the schema) and to read and write them.

**Without the right to change tables**, set `DATABASE_MIGRATE=false`: madAuth then only checks that the tables are up to date and doesn't start if they are not, with the SQL to run in its message. Create them yourself with the SQL from `npx @madauth/server schema --dialect postgres`, and before you deploy a newer madAuth run the changes since your version, `schema --dialect postgres --from <version>` (see [Schema versions](#schema-versions)); then record the version in `madauth_schema`.

**Connections.** Each instance keeps a pool of up to 10 connections to the database, e.g. to CloudNativePG's `-rw` Service. On AWS Lambda every function instance has its own pool, so many concurrent instances can use up the database's `max_connections`: put RDS Proxy in front of it, or create the adapter yourself with a smaller pool (`pool: { max: 1 }`, see below). A connection that breaks, e.g. when the primary fails over, is dropped and replaced by a new one at the next query, and the log says so (as a warning; as information when the database ended the connection at its own `idle_session_timeout`, which is expected, e.g. after a Lambda instance was frozen); a request that was using it at that moment fails once with `500`. Nothing is sent again: a write sent twice could count twice, e.g. a single-use code. The database must be reachable at start: madAuth doesn't start without it, and your orchestrator starts it again.

**TLS.** The URL's `sslmode` follows the [`pg`](https://node-postgres.com/features/ssl) driver: `sslmode=require` checks the server's certificate as `verify-full` does. With a certificate of your own CA, e.g. CloudNativePG's, mount the CA file in the container and add `sslrootcert=<path>`; `uselibpqcompat=true&sslmode=require` encrypts without checking the certificate, as libpq's `require` does. Without `sslmode`, the connection is not encrypted.

To create the adapter in your own entry file, e.g. with other pool settings:

```ts
import { start } from '@madauth/server/node';
import { openPostgresAdapter } from '@madauth/server/postgres';

await start({ store: await openPostgresAdapter(process.env.PG_URL!, { pool: { max: 5 } }) });
```

On Kubernetes, the image runs as the numeric user `1000`, so `runAsNonRoot` works, and it runs with `readOnlyRootFilesystem`: with Postgres, madAuth writes no files. Use `GET /health` for the readiness probe: it answers without asking the database, so a failover doesn't take every instance out of the Service at once. Every instance needs the same `MADAUTH_SIGNING_KEY` (or the same keys in [AWS KMS](#aws-kms) or [Vault](#vault-and-openbao)).

### MySQL and MariaDB

Store the users in MySQL (8.0.17 or newer) or MariaDB (10.2 or newer) with `DATABASE_URL=mysql://<user>:<password>@<host>:3306/<database>`; `mariadb://` means the same. Tested with MySQL 8.4 and MariaDB 11. Write special characters of the user name and the password URL-encoded (`%40` for `@`). The madAuth Docker image and the Lambda and Azure bundles contain the driver; with madAuth from npm, install it next to it:

```bash
npm install mysql2
```

**The tables create themselves.** At start, madAuth creates its tables (`madauth_user`, `madauth_account`, …, see [Custom store adapter](#custom-store-adapter)) in an empty database and upgrades those of an older madAuth. The database itself must exist. The schema version the tables have is in the table `madauth_schema`. A named lock (`GET_LOCK`) makes instances that start at the same time take turns: one creates or upgrades the tables, the others wait (up to 10 minutes) and find them done. MySQL can't undo a change to a table, so a start that dies half-way leaves the change half done; the next start finishes it. The lock is one server's: with several servers that all take writes (Galera, Group Replication in multi-primary mode), start one instance of a new madAuth version first. A database that a newer madAuth has upgraded is refused, as is one that has madAuth's tables but no `madauth_schema` (the error says how to record their version). The database user needs `CREATE`, `ALTER`, `DROP` and `INDEX` on the database besides `SELECT`, `INSERT`, `UPDATE` and `DELETE`.

**Text is compared exactly**, unlike with MySQL's defaults, where `é` equals `e`: madAuth's tables have the collation `utf8mb4_0900_bin` (MySQL) or `utf8mb4_nopad_bin` (MariaDB), whatever the database's default is. madAuth checks this at every start, and doesn't start with tables that were made by hand with another one; the error has the SQL that corrects them. A value that is too long for its column is an error, never cut off, whatever the server's `sql_mode` is.

**Without the right to change tables**, set `DATABASE_MIGRATE=false`: madAuth then only checks that the tables are up to date and doesn't start if they are not, with the SQL to run in its message. Create them yourself with the SQL from `npx @madauth/server schema --dialect mysql` (the same for MariaDB), and before you deploy a newer madAuth run the changes since your version, `schema --dialect mysql --from <version>` (see [Schema versions](#schema-versions)); then record the version in `madauth_schema`.

**TLS.** Add `ssl-mode` to the URL; it means what it means to MySQL's own programs. Without it, the connection is not encrypted.

| `ssl-mode` | Encrypted | Checks the server's certificate |
| --- | --- | --- |
| `VERIFY_IDENTITY` (recommended) | yes | yes, and that it is for this host |
| `VERIFY_CA` | yes | yes, but not the host |
| `REQUIRED` | yes | no |
| `DISABLED` | no | no |

The two that check trust the CAs that Node.js knows; for another CA, e.g. Amazon RDS's or your own, mount its file in the container and add `ssl-ca=<path>`: `mysql://…/madauth?ssl-mode=VERIFY_IDENTITY&ssl-ca=/certs/ca.pem`. `PREFERRED` is refused, since the driver can't fall back.

Without TLS, a MySQL 8 user (`caching_sha2_password`) can sign in only if you also add `allowPublicKeyRetrieval=true`: the driver then takes the key that protects the password from the server unchecked, so use it only on a network you trust. Without it the start may still work for as long as the server remembers the user, and fail after the server was restarted. MariaDB's users don't need it.

**Connections.** Each instance keeps a pool of up to 10 connections; `connectionLimit=<n>` (1 or more) in the URL changes that. On AWS Lambda every function instance has its own pool, so many concurrent instances can use up the database's `max_connections`: use `connectionLimit=1`. RDS Proxy helps little here, since it [pins](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy-pinning.html) a connection that uses prepared statements, as madAuth does. A connection that breaks, e.g. when the primary fails over, is dropped and replaced by a new one at the next query, and the log says so; one whose statement failed is replaced too, so an instance doesn't stay on a former primary that is read-only now. A request that was using the connection at that moment fails once with `500`. Nothing is sent again, since a write sent twice could count twice, e.g. a single-use code; the one exception is a statement that MySQL rolled back itself to end a deadlock. The database must be reachable at start: madAuth doesn't start without it, and your orchestrator starts it again.

To create the adapter in your own entry file, e.g. with other settings of [`mysql2`'s pool](https://sidorares.github.io/node-mysql2/docs/examples/connections/create-pool):

```ts
import { start } from '@madauth/server/node';
import { openMysqlAdapter } from '@madauth/server/mysql';

await start({ store: await openMysqlAdapter(process.env.MYSQL_URL!, { pool: { connectionLimit: 5 } }) });
```

### Cloudflare D1

On [Cloudflare Workers](#cloudflare-workers), store the users in a [D1](https://developers.cloudflare.com/d1/) database with `DATABASE_URL=d1:<binding>`, the name the database is bound to the Worker with in `wrangler.jsonc`:

```jsonc
"vars": { "DATABASE_URL": "d1:DB" },
"d1_databases": [{ "binding": "DB" }]
```

Without a `database_id`, `wrangler deploy` creates the database and writes its id into the file.

**The tables create themselves.** The first request to a new version of the Worker creates madAuth's tables in an empty database, or upgrades those of an older madAuth. The change is one transaction that only one of several instances can make, so instances that start at the same time don't disturb each other, and an interrupted upgrade leaves the tables as they were. The schema version is in the table `madauth_schema`. If you created the tables yourself, record the version they were created for:

```sql
CREATE TABLE IF NOT EXISTS madauth_schema (version INTEGER NOT NULL);
INSERT INTO madauth_schema VALUES (19);
```

**Rolling back.** A madAuth older than the tables refuses the database when an instance starts. To go back, restore the database to the time before the upgrade with [Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/) (it keeps 30 days on the Paid plan) as well; what users did since is lost.

**Every query goes to the primary database,** also with read replication on, so an ended session or a used code counts at once everywhere. The primary is in one region, and a request makes several queries, so for users far from it [Smart Placement](https://developers.cloudflare.com/workers/configuration/placement/) can help: it runs the Worker near the database.

To create the adapter in your own entry file, use `openD1Adapter(env.DB)` from `@madauth/server/d1`.

## Hosting

Ready-made deployment templates are in [`deploy/`](../deploy/README.md). On AWS, [`deploy/aws`](../deploy/aws/README.md) creates the Lambda function, the DynamoDB table and the secrets in the Parameter Store with one `cdk deploy`. On Google Cloud, [`deploy/google-cloud`](../deploy/google-cloud/README.md) does it with Terraform, see [Google Cloud Run](#google-cloud-run).

### Node

With Node.js 22.13 or newer, install the package and start the server:

```bash
npm install @madauth/server
```

```bash
npx @madauth/server start --env-file .env
```

`--env-file` reads the settings from a file. A variable that is already set in the environment wins, so `PORT=9000 npx @madauth/server start --env-file .env` listens on another port. Every command takes it. Without it, the server reads the environment only.

`npx @madauth/server init` writes such a file. It asks for your app's URL and the sign-in methods, and every question is also an option (`--yes` takes the defaults); see [Getting started](getting-started.md). Run `npx @madauth/server` for all commands.

In production, run it as in [Hardening](#hardening).

### Docker

Run the published image (for `linux/amd64` and `linux/arm64`). Pin a version, e.g. `ghcr.io/inouiw/madauth-server:0.1.0`, in production:

```bash
docker run --rm -p 8787:8787 --env-file .env -v madauth-data:/data ghcr.io/inouiw/madauth-server
```

The `madauth-data` volume keeps a SQLite database (`DATABASE_URL=sqlite:/data/madauth.db`) when the container is removed. With [Postgres](#postgres), [MySQL or MariaDB](#mysql-and-mariadb) the container needs no volume. In production, add the flags from [Hardening](#hardening).

To build the image yourself, run this from the repository root:

```bash
docker build -f packages/server/Dockerfile -t madauth-server .
```

There is also a `docker-compose.yml` in `packages/server` that builds and runs it from the repository, with the settings from [Hardening](#hardening). The container exposes `GET /health` for health checks.

With e-mail & password sign-in, the container must reach your webhook receiver. A receiver on your own machine, e.g. the development receiver, is `http://host.docker.internal:8790/webhook` from inside the container.

### AWS Lambda

Download `madauth-server-lambda.mjs` from a [GitHub release](https://github.com/inouiw/madAuth/releases), or take `dist/standalone/lambda.mjs` from the `@madauth/server` npm package. In this repository, build it with:

```bash
npm run build -w packages/server
```

The [AWS CDK template](../deploy/aws/README.md) does all of the following for you. By hand: deploy the bundle, as `lambda.mjs`, with the handler `lambda.handler` on a Node.js 22 or newer runtime. Put it behind a Function URL, API Gateway (HTTP API) or an ALB, and set the environment variables on the function.

Environment variables of a function can be read by everyone who may view its configuration. To keep `MADAUTH_SIGNING_KEY` and the other secrets in the Parameter Store or Secrets Manager instead, write a small entry file and pass `env`: a function that loads the settings. It runs once, before the first request:

```ts
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import { createHandler } from '@madauth/server/lambda';

const ssm = new SSMClient({});
const secret = async (name: string) =>
  (await ssm.send(new GetParameterCommand({ Name: name, WithDecryption: true }))).Parameter?.Value;

export const handler = createHandler({
  env: async () => {
    const [signingKey, webhookSecret] = await Promise.all([
      secret('/madauth/signing-key'),
      secret('/madauth/webhook-secret'),
    ]);
    return { ...process.env, MADAUTH_SIGNING_KEY: signingKey, WEBHOOK_SECRET: webhookSecret };
  },
});
```

`register` (Azure Functions) and `start` (Node) take the same `env` option.

A receiver needs no webhook secret when it checks the `v1a` signatures (see [Signatures](#signatures)), or, as a Lambda function too, the caller (see [AWS IAM](#aws-iam)).

### Google Cloud Run

The [Terraform template](../deploy/google-cloud/README.md) runs the published image on Cloud Run, with the users in Cloud SQL for PostgreSQL and the secrets in Secret Manager. By hand, or in a Terraform configuration of your own:

- **The image:** Cloud Run pulls `ghcr.io/inouiw/madauth-server:<version>` itself, and sets `PORT` to the container port you choose.
- **The database:** with Cloud Run's Cloud SQL connection, the database is a Unix socket in the container: `DATABASE_URL=postgres://<user>@/<database>?host=/cloudsql/<project>:<region>:<instance>`. The password can stay out of the URL, in `PGPASSWORD`, which the Postgres driver reads. Limit the service's instances so that 10 connections each stay below the database's `max_connections`.
- **The keys:** `MADAUTH_KEY_SERVICE=local`, with `MADAUTH_SIGNING_KEY` from Secret Manager in a pinned version. There is no key service for Google Cloud KMS yet.
- **The browser's address:** `CLIENT_IP_HEADER=x-forwarded-for`, when browsers reach Cloud Run directly.
- **Your app's origin:** route `/auth/*` and `/.well-known/*` to the service with a reverse proxy or a load balancer. Firebase Hosting doesn't work: it removes madAuth's cookies.

### Azure Functions

Get `madauth-server-azure.mjs` (or `dist/standalone/azure.mjs`) as above, then deploy it as `azure.mjs`, the main file of a Node.js (v4 programming model) function app. It registers one HTTP function for all routes.

Add a `host.json` that removes the default `/api` route prefix:

```json
{
  "version": "2.0",
  "extensions": { "http": { "routePrefix": "" } }
}
```

And a `package.json` that points to the bundle:

```json
{ "type": "module", "main": "azure.mjs" }
```

Set the environment variables as application settings.

For e-mail & password sign-in on Lambda or Azure, SQLite does not fit: their file system is not persistent. On Lambda, use [DynamoDB](#dynamodb): `DATABASE_URL=dynamodb:<table>` works with the bundle as it is. On Azure, use [Postgres](#postgres) (`DATABASE_URL=postgres://…`), [MySQL or MariaDB](#mysql-and-mariadb) (`DATABASE_URL=mysql://…`), both in the bundle as well, or a [custom store adapter](#custom-store-adapter). Password hashing needs about 32 MB per sign-in; give a Lambda function at least 256 MB.

### Cloudflare Workers

[`deploy/cloudflare`](../deploy/cloudflare/README.md) is a Worker ready to deploy, with the steps. To add madAuth to a Wrangler project of your own, install `@madauth/server` and make this the Worker's main file:

```ts
export { default } from '@madauth/server/cloudflare';
```

- **Settings** are the Worker's variables, with the names from [Configuration](#configuration); `MADAUTH_SIGNING_KEY` and `WEBHOOK_SECRET` are secrets of the Worker (`wrangler secret put`), never `vars`. To load them from elsewhere, e.g. the Secrets Store, export `createWorker({ env })` instead: `env` gets the Worker's bindings and returns the settings, once per instance.
- **Users** are in [D1](#cloudflare-d1): `DATABASE_URL=d1:<binding>`.
- **Routes**: `/auth/*` of your app's domain, and one for each file madAuth serves under `/.well-known/`: `jwks.json`, `webhook-keys.json`, `openid-configuration` and `oauth-authorization-server`. Don't route `/.well-known/*`: the Worker answers 404 for files it doesn't know, so your app's own, e.g. `apple-app-site-association`, `security.txt` or an ACME challenge, would be gone.
- **The compatibility date** must be 2026-08-04 or later, which includes the Node.js compatibility madAuth needs; with an earlier one, add the flag `nodejs_compat`.
- **Add the flag `global_fetch_strictly_public`** if your webhook receiver or `API_KEY_SCOPES_URL` is on the same domain: without it, Cloudflare sends such a call past your Workers to the origin.

**Passwords need the Workers Paid plan.** Hashing a password takes about 100 to 200 ms of CPU time (see [Password security](password-security.md#hashing)); the Free plan ends a request after 10 ms, the Paid plan after 30 seconds. madAuth doesn't use a weaker hash to fit. The limits aren't enforced by `wrangler dev`, so a password sign-in that works there still fails on the Free plan. A hash needs 32 MB for a moment, and an instance has 128 MB; it computes one at a time.

Not available on Workers:

- **`MADAUTH_KEY_SERVICE=aws-kms`** and **`WEBHOOK_AUTH=aws-iam`**: a Worker has no AWS role. Use [`vault-transit`](#vault-and-openbao) with `VAULT_TOKEN` as a secret (a Worker has no files for the other two ways, and must reach Vault over the internet with a public certificate), or `local`, with the key as a secret; the receiver checks the `v1a` signature or `WEBHOOK_SECRET`.
- **`sqlite:`, `postgres://`, `mysql://` and `dynamodb:`** as `DATABASE_URL`. Postgres and MySQL through Hyperdrive are open ([#100](https://github.com/inouiw/madAuth/issues/100)): by default Hyperdrive answers queries from a cache, so an ended session could go on and a wrong code not be counted. Another database takes a [store adapter of your own](#registering-your-adapter).

### Your own Node server

`start` runs madAuth as a server of its own. To serve it from your own Node server instead, create the app:

```ts
import { createApp, loadConfig } from '@madauth/server';

const app = createApp(await loadConfig(process.env)); // a Hono app: app.fetch(request) → response
```

### Hardening

Whoever can read the server's memory, or plant a file that it runs, gets what the server has: every record it reads and, with the `local` [key service](#key-service), its keys. On a host you run yourself, the ways in are a core dump, a debugger, swap and a writable file system. Close them.

In the container, the `docker-compose.yml` in `packages/server` sets these. The image already runs as the unprivileged `node` user, by its number (`1000:1000`, so Kubernetes' `runAsNonRoot` accepts it), with `--disable-sigusr1` (see below):

- **`read_only: true`** (`--read-only`): the container's file system is read-only, so nobody can change the image's files, the server's code among them. Only the data volume, for the SQLite database and its WAL files (`-wal`, `-shm`), and `/tmp` stay writable. With Postgres, MySQL or MariaDB, madAuth writes no files at all.
- **`tmpfs: [/tmp]`** (`--tmpfs /tmp`): temporary files go to memory, and are gone when the container stops.
- **`cap_drop: [ALL]`** (`--cap-drop ALL`): no Linux capabilities, not even for a process that becomes root. The server needs none.
- **`security_opt: [no-new-privileges:true]`** (`--security-opt no-new-privileges`): no process gains privileges through a setuid program such as `su`, so the `node` user stays unprivileged.
- **`ulimits: { core: 0 }`** (`--ulimit core=0`): no core dumps. A core dump is a copy of the server's memory, written to a file when it crashes.

With `docker run`:

```bash
docker run --rm -p 8787:8787 --env-file .env -v madauth-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
  ghcr.io/inouiw/madauth-server
```

On the host, for Docker and for Node alike:

- **No swap, or encrypted swap.** The kernel may write any part of the server's memory to swap, where it stays after the server stops. Turn swap off (`swapoff -a`, and remove it from `/etc/fstab`) or encrypt it. In Docker, you can keep just the container out of swap instead: give `--memory-swap` the same value as `--memory` (`memswap_limit` and `mem_limit` in compose).
- **Never `--inspect`, and no heap snapshots in production.** `--inspect` opens a debugger that reads all of the server's memory; a heap snapshot (`--heapsnapshot-signal`, `--heapsnapshot-near-heap-limit`, `v8.writeHeapSnapshot()`) writes it to a file. Check `NODE_OPTIONS` too. Node also starts the debugger when it gets the signal `SIGUSR1`, which any process of the same user can send; `--disable-sigusr1` (Node 22.14 or newer) turns that off: `NODE_OPTIONS=--disable-sigusr1 npx @madauth/server start --env-file .env`.
- **No core dumps.** In Docker, the `ulimits` setting above. With Node on the host, run `ulimit -c 0` before you start it, or set `LimitCORE=0` in its systemd unit. When `/proc/sys/kernel/core_pattern` starts with `|`, the kernel hands each crash to that program whatever the limit, for containers too. systemd-coredump keeps no dump at a limit of 0; check any other.

AWS Lambda, Azure Functions and Cloudflare Workers need none of this: the platform runs the code in managed, isolated environments.

## Webhooks

madAuth calls one URL of yours, `WEBHOOK_URL`, to send e-mails, to let you decide on sign-ups, and to tell you what happened. This works the same in Docker, Lambda and Azure, and the receiver can be written in any language.

Each call is a `POST` with a JSON body `{ "type": "…", "data": { … } }`:

| `type` | When | `data` | Your answer | If it fails (no 2xx within the time, or unreachable) |
| --- | --- | --- | --- | --- |
| `email.send_verification` | Sign-up, or "send the e-mail again" | `to`, `link`, `code`, `expiresAt`, `site`, `locale`, `user { id, name }` | 2xx within 10 s, once you have taken over the e-mail (e.g. your mail service accepted it) | The request fails with `503 temporarily_unavailable`, and the user sees that e-mails can't be sent right now. They can retry at once. |
| `email.send_password_reset` | "Forgot password?" | the same | the same | the same |
| `email.send_signin_link` | A sign-in with the [e-mail link](email-link-security.md): the link signs in, the code too | the same (the link lives 15 minutes) | the same | the same |
| `email.send_already_registered` | Sign-up with an address that already has a confirmed account | `to`, `link` (the sign-in page), `site`, `locale`, `user`, `methods` (how the user signs in, e.g. `["google"]`) | the same | the same |
| `email.send_password_reset_no_password` | "Forgot password?" for a user without a password, who signs in with Google, GitHub, the e-mail link or the authenticator app: tell them so | the same | the same | the same |
| `email.send_sign_in_hint` | Someone who couldn't sign in asked how the address signs in (the [sign-in hint](sign-in-methods.md#the-sign-in-hint)): tell its owner | the same | the same | the same |
| `email.send_no_account` | The same question for an address nobody signs in with: tell it that it has no account here. It may be a stranger's address, so the call has no `user`. Leave the type out of the list to send such addresses nothing. | `to`, `link` (the sign-in page), `site`, `locale` | the same | the same |
| `email.send_email_change` | A signed-in user asked to [change their address](sign-in-methods.md#changing-the-address): the link and the code change it. Goes to the new address (`to`). | `to`, `link`, `code`, `expiresAt`, `site`, `locale`, `user { id, name }` | the same | the same |
| `email.send_email_changed` | A user's address changed: a notice to the former address (`to`), without the new one. Not sent for an admin's [reset with a new address](#resetting-a-users-sign-in). | `to`, `link` (the page the user changed it from), `site`, `locale`, `user { id, name }` | the same | Logged; the change stays. |
| `email.send_impersonated` | An [impersonation](#impersonation) of the user is about to start: a notice to them. | `to`, `user { id, name }`, `reason` (if the person gave one: it is meant for the user), `startedAt`, `expiresAt` (milliseconds since 1970), `site`, `locale` (of the person who acts) | the same | `503 temporarily_unavailable`: the impersonation doesn't start. |
| `sms.send_code` | An [SMS code](sms-security.md): confirming a new number (`setup`), the second step of a sign-in (`signin`), or approving a change to the number (`approve`) | `to` (the number, E.164), `code`, `purpose`, `expiresAt`, `site`, `locale`, `user { id, name }` | 2xx within 10 s, once your SMS service accepted it | `503 temporarily_unavailable`; the user can retry at once |
| `user.signing_up` | Before a user is created: a sign-up with a password, with the authenticator app or with a passkey, the first Google or GitHub sign-in of an address nobody has, or the first e-mail link for one | `email`, `name`, `locale`, `method` (`password`, `google`, `github`, `authenticator`, `email-link` or `passkey`) | 2xx within 10 s. `{ "allow": false, "message": "…" }` refuses the sign-up and the user sees your message (`403 signup_rejected`); any other 2xx allows it. | The sign-up is refused with `503 temporarily_unavailable`: without your answer, nobody signs up. |
| `user.signed_up` | A user's sign-up is complete: their first session started, so they have their sign-in method and every second factor its policy requires. Sent once per user, before that sign-in's `user.signed_in`. | `user`, `method` | 2xx within 5 s | Logged; the request still succeeds. |
| `user.email_verified` | An address was confirmed with the link or code of `email.send_verification` or `email.send_signin_link` | `user`, `method` (`password`, `authenticator`, `passkey` or `email-link`), `via` (`link` or `code`) | the same | the same |
| `user.email_changed` | A user's address changed: they confirmed a new one, or an admin [reset their sign-in](#resetting-a-users-sign-in) with a new one | `user` (with the new address), `previousEmail`, `via` (`link` or `code`; for the user's own change), `by` and `byApiKey { id, name }` (for an admin's) | 2xx within 5 s | Logged; the request still succeeds. |
| `user.password_reset` | A password was reset (older sessions end) | `user` | the same | the same |
| `user.password_changed` | A signed-in user changed their password (their other sessions end) | `user` | the same | the same |
| `user.signed_in` | Someone signed in, including after confirming or resetting | `user`, `method` (`password`, `google`, `github`, `authenticator`, `email-link` or `passkey`), `secondFactor` (`passkey`, `authenticator`, `recovery_code` or `sms`, when there was a second step), `session { id, browser, os, ip }` (the new [session](#seeing-and-ending-sessions) and its device, e.g. to tell the user "New sign-in from Firefox on macOS"; absent for the tokens of an [OpenID Connect](#openid-connect-provider) token exchange, which start no session) | the same | the same |
| `user.session_ended` | A [session](#seeing-and-ending-sessions) ended before it expired: `reason` `ended` (the user ended it from another session, or an admin did), `signed_out` (a sign-out at its browser, or a sign-in there that goes on to a second step), `replaced` (a new session at its browser) or `limit` (a new session of the user beyond the 50 a user can have: the one with the oldest activity) or `impersonation_over` (whoever [acted as the user](#impersonation) ended it, or could no longer do so). One call per session. Not for a password reset or change, a reset of the sign-in or a deletion, whose own events say that every (other) session ended. | `user`, `session { id }`, `reason`, `by` (the admin's address, when an admin ended it), `byApiKey { id, name }` (when the admin used an API key) | the same | the same |
| `user.deleted` | A user deleted their account, or an admin [deleted the user](#deleting-a-user) | `user`; when an admin deleted them, also `by` (the admin's address) and `byApiKey { id, name }` (when the admin used an API key) | the same | the same |
| `user.claims_changed` | An admin set the claims of a user, or [`INITIAL_ADMIN_EMAIL`](#the-first-admin) gave a user the role `admin` | `user` (with the new claims), `claims`, `by` (the admin's address, or `INITIAL_ADMIN_EMAIL`), `byApiKey { id, name }` (when the admin used an [API key](api-keys.md)) | the same | the same |
| `user.second_factor_enabled` | A user set up or replaced a second factor: the authenticator app as the second step of their sign-in method, or a phone number for SMS codes | `user`, `method` (`authenticator` or `sms`), `phone` (for `sms`) | the same | the same |
| `user.second_factor_disabled` | A user removed a second factor | `user`, `method` (`authenticator` or `sms`) | the same | the same |
| `user.recovery_code_used` | A recovery code was used instead of the app | `user`, `remaining` (recovery codes left) | the same | the same |
| `user.method_added` | A signed-in user added a [sign-in method](sign-in-methods.md): a password, the e-mail link, Google, GitHub or a passkey | `user`, `method`, `email` (Google's or GitHub's address), `passkey { id, name }` (for a passkey) | the same | the same |
| `user.method_removed` | A user removed one | `user`, `method`, `passkey { id, name }` (for a passkey) | the same | the same |
| `user.sign_in_reset` | An admin [reset the sign-in](#resetting-a-users-sign-in) of a user: their methods and second factors are gone, and they sign up again | `user`, `by` (the admin's address), `byApiKey { id, name }` (when the admin used an API key) | the same | the same |
| `user.impersonated` | An [impersonation](#impersonation) of `user` started | `user`, `by` (the address of the person who acts), `actorId` (their user id), `session { id }`, `reason` (if given), `startedAt`, `expiresAt` | the same | the same |
| `user.api_key_created` | A user made an [API key](api-keys.md) | `user`, `apiKey { id, name, scopes, createdAt, expiresAt, lastUsedAt }` (never the key itself) | the same | the same |
| `user.api_key_revoked` | A user or an admin revoked one | `user`, `apiKey { id, name }`, `by` (the admin's address, when an admin revoked it) | the same | the same |
| `provider.added`, `provider.changed`, `provider.removed` | An admin, or the [setup token](#first-setup), added, changed or removed a [sign-in provider](#providers) | `provider { id, kind, name, clientId, hasClientSecret, callbackUrl, createdAt, updatedAt }` (never its secret), `by` (the admin's address; null for the setup token, with `bySetupToken: true`) | the same | the same |

- The prefix says what a call is: `email.send_*` and `sms.send_*` hand over a message for you to send, `user.signing_up` asks you to decide, and the other `user.*` types tell you what happened.
- `user` in an event is `{ id, email, name, claims }` (`name` and `claims` when there are any): never the provider's `picture`, which the session's user has, nor how the session was authenticated (`amr`), nor its `sessionId` (`user.signed_in` and `user.session_ended` name the session in `session`).
- A user signs up with one method and can [add more](sign-in-methods.md) while signed in (`user.method_added`). The authenticator app and SMS codes are told as second factors (`user.second_factor_*`), whether or not the app also signs in on its own; setting up or replacing the app a user signed up with is part of their sign-up (`user.signed_up`), so no `user.second_factor_*` is sent for it, nor `user.method_added` for the passkey a user signs up with.
- `link` already contains the token: send it as it is, or leave it out of the confirmation and sign-in e-mails and send only the code; then pass `emailTexts: 'code-only'` to `Madauth.initialize`, so the dialog doesn't mention a link (see [E-mails without a link](styling.md#e-mails-without-a-link)). `code` is the 6-digit code, `site` the app's host (e.g. `app.example.com`), `locale` the user's language (e.g. `de-CH`) if known: the `locale` your app passed to `Madauth.initialize`, else the page's or the browser's language.
- Only the types in `WEBHOOK_EVENTS` are sent, so list what your receiver handles. E-mail & password sign-in is on when `email.send_verification` and `email.send_password_reset` are in the list, the e-mail link when `email.send_signin_link` is, SMS codes when `sms.send_code` is, [changing the address](sign-in-methods.md#changing-the-address) when `email.send_email_change` is (add `email.send_email_changed` too, so the former address is told); a receiver that only wants events (e.g. `user.signed_in`) is fine on a Google-only server.
- Without `email.send_already_registered` in the list, a sign-up with an address that already has a confirmed account is answered like any other and no e-mail is sent; the same goes for `email.send_password_reset_no_password` and "Forgot password?" for a user without a password. Keep both in the list unless your receiver can't send them: without them the answer comes faster for such an address, see [Password security](password-security.md#no-account-enumeration). Without `user.signing_up`, every sign-up is allowed.
- madAuth waits for each call before it answers the browser, because AWS Lambda stops a function as soon as it has answered. Keep receivers fast.

### The size of a call

Every call, `<webhook-id>.<webhook-timestamp>.<body>`, is at most 4096 bytes, the most AWS KMS signs with Ed25519, so the `v1a` signature is never missing. The limits that keep it so (a test builds the largest call of each type from them):

- claims: 1024 bytes as JSON (see [Claims](#claims));
- names, typed or from a provider (Google, GitHub, Microsoft, Apple, Facebook, X, an OpenID Connect provider and its presets): cut to 100 characters, without control characters;
- e-mail addresses: 254 bytes in UTF-8, without quotes, backslashes or control characters; a provider's address that isn't one doesn't sign in (`email_unverified`);
- `redirectTo`, of which the e-mail links are made: 1024 bytes as a URL (`400 invalid_options`);
- an API key: at most 20 scopes;
- providers: at most 20; an OpenID Connect provider's issuer 256 characters, its extra scopes 512 characters in all, Apple's bundle ids 512 characters in all;
- the hosts of `MADAUTH_ISSUER` and `ALLOWED_ORIGINS`: 253 characters, as any domain name;
- a session's IP address (`user.signed_in`): at most 45 characters, the longest IPv6 address in text (one with a zone id, `fe80::1%eth0`, longer than that is recorded as unknown); its browser and system come from madAuth's short lists;
- no `picture` in a call.

### Signatures

Every call is signed in the [Standard Webhooks](https://www.standardwebhooks.com/) format. The headers are `webhook-id`, `webhook-timestamp` and `webhook-signature`, which holds one or more signatures of `<id>.<timestamp>.<body>`, separated by spaces:

- **`v1a,<base64 Ed25519 signature>`**, by the [webhook signing key](#webhook-signing-key) of the key service, when it has one (`init` and the AWS template set one up). The receiver checks it with the public key alone: no secret is shared, so neither a leak at the receiver nor anyone who reads its configuration can make it accept a call.
- **`v1,<base64 HMAC-SHA256>`**, keyed with the base64 part of `WEBHOOK_SECRET` after `whsec_`, when it is set: for receivers that check the shared secret, e.g. one written before madAuth signed `v1a`. With `WEBHOOK_PREVIOUS_SECRET`, one more `v1` signature (see [Changing the webhook secret](#changing-the-webhook-secret)).

A call carries `v1a` first, then the `v1` signatures. A receiver accepts it when one signature it checks is valid, and skips the versions it doesn't know, as the specification says.

madAuth publishes the public keys at `<MADAUTH_ISSUER>/.well-known/webhook-keys.json`, the one that signs first:

```json
{ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "<public key, base64url>", "alg": "Ed25519", "use": "sig", "kid": "<RFC 7638 thumbprint>" }] }
```

A receiver fetches the list over https, keeps it, and fetches it again when a `v1a` signature matches none of its keys (madAuth may have begun to sign with a new key), but not on every such call: anyone can send a call with a wrong signature. It never trusts a key that comes with a call. A Standard Webhooks library that takes a public key as `whpk_<base64>` gets it from `x`: base64url-decoded, base64-encoded, with `whpk_` in front. Verify each call against the **raw** body before you trust it, and reject calls older than five minutes. In JavaScript:

```ts
import { verifyWebhook, webhookKeys } from '@madauth/server/webhook';

// Once, at start: fetched at the first call, kept for ten minutes, fetched again (at most every 30 seconds) for a key it doesn't know.
const keys = webhookKeys('https://app.example.com/.well-known/webhook-keys.json');

const body = await request.text();
if (!(await verifyWebhook({ keys }, request.headers, body))) return new Response(null, { status: 401 });
const { type, data } = JSON.parse(body);
```

With a key list, `verifyWebhook` answers a promise: always `await` it, since a promise is truthy whatever it resolves to. `{ keys, secret: process.env.WEBHOOK_SECRET }` accepts a `v1a` or a `v1` signature, e.g. while you [move a receiver to v1a](#moving-a-receiver-to-v1a). With the secret alone, `verifyWebhook(process.env.WEBHOOK_SECRET!, request.headers, body)` checks `v1` and answers at once, as before. `webhookKeys` takes `maxAgeSeconds`, `cooldownSeconds`, `fetch` and `onError` (default: `console.error`; a failed fetch keeps the keys fetched before). The URL must be https, except `localhost`, `127.0.0.1`, `[::1]` and `host.docker.internal`.

The calls contain e-mail links and codes, so `WEBHOOK_URL` must be https, except for a receiver on the same machine (`localhost`, `127.0.0.1`, or `host.docker.internal` from a Docker container). Calls with the same `webhook-id` are the same call; madAuth does not retry by itself.

### Moving a receiver to v1a

A deployment from before madAuth signed `v1a` has `WEBHOOK_SECRET`, and its receiver checks `v1`. Nothing changes for it until it adds a webhook key; then it can move without a gap, and without a breaking upgrade:

1. **Add the webhook key** and restart madAuth: with `local`, `npx @madauth/server generate-key --ed25519` into the set of `MADAUTH_SIGNING_KEY` (`{"keys":[<your ES256 key>,<Ed25519 key>]}`); with `aws-kms`, `npx @madauth/server kms-setup` (or deploy the AWS template, which adds it by itself); with `vault-transit`, [the key in Vault](#vault-and-openbao). Every call now carries both signatures, `v1a` and `v1`, in its one `webhook-signature` header; the receiver still checks `v1` and skips `v1a`. `/.well-known/webhook-keys.json` lists the key.
2. **Let the receiver check `v1a`**, with the secret still accepted: `verifyWebhook({ keys: webhookKeys('<MADAUTH_ISSUER>/.well-known/webhook-keys.json'), secret: process.env.WEBHOOK_SECRET }, …)`, or for the receivers of [madAuth-webhooks](https://github.com/inouiw/madAuth-webhooks), `WEBHOOK_KEYS_URL` next to `WEBHOOK_SECRET`. Check its log: the calls are accepted.
3. **Remove `WEBHOOK_SECRET`** (and `WEBHOOK_PREVIOUS_SECRET`) from madAuth and restart it: the calls carry `v1a` alone.
4. **Remove the secret from the receiver**, which checks `v1a` alone from then on. The secret is gone from both sides.

Back to `v1` at any step: put `WEBHOOK_SECRET` back (step 3) or take the key out (step 1). On AWS with the template, see [Moving the receiver to v1a](../deploy/aws/README.md#moving-the-receiver-to-v1a).

### Changing the webhook secret

For a receiver that checks `v1`. One that checks `v1a` holds no secret, and the [webhook signing key](#webhook-signing-key) is rotated on madAuth's side alone.

madAuth and the receiver share `WEBHOOK_SECRET`, so changing it in one place would make the receiver refuse every call until the other has it too: no e-mails, and with `user.signing_up` no sign-ups. To change it without such a gap, e.g. after it may have leaked:

1. Generate a new secret (`npx @madauth/server generate-webhook-secret`). Set it as `WEBHOOK_SECRET`, and the old one as `WEBHOOK_PREVIOUS_SECRET`, and restart madAuth (every instance). Each call now carries two signatures in its `webhook-signature` header, separated by a space, as [Standard Webhooks](https://www.standardwebhooks.com/) allows; a receiver with either secret accepts it. madAuth logs a reminder at start while the previous secret is set.
2. Give the receiver the new secret.
3. Remove `WEBHOOK_PREVIOUS_SECRET` and restart madAuth.

This needs a receiver that accepts any one of several signatures, as the specification says: `verifyWebhook` does, and so do the Standard Webhooks libraries and the receivers of [madAuth-webhooks](https://github.com/inouiw/madAuth-webhooks). On AWS with the template, see [Changing the webhook secret](../deploy/aws/README.md#changing-the-webhook-secret).

### AWS IAM

When madAuth runs on AWS and the receiver is a Lambda function with a Function URL, IAM replaces the shared secret. With `WEBHOOK_AUTH=aws-iam`, madAuth signs each call with [Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html) (service `lambda`), with the credentials of its environment: on Lambda its function's role, elsewhere what the AWS SDK's default chain finds, e.g. the role of an ECS task or EC2 instance. The Function URL has `AWS_IAM` auth, so AWS refuses a call that isn't signed by a principal allowed to invoke it before the receiver runs. Nobody has a secret that could make the receiver act as if madAuth called: the role's credentials are temporary, AWS rotates them, and nobody copies them.

- `WEBHOOK_URL` is the Function URL, `https://<id>.lambda-url.<region>.on.aws/`; madAuth signs for its region.
- `WEBHOOK_SECRET` and `WEBHOOK_PREVIOUS_SECRET` must not be set: madAuth refuses to start with a secret and `WEBHOOK_AUTH=aws-iam`. The calls carry `webhook-id` and `webhook-timestamp` as before, and no `webhook-signature`.
- madAuth's role needs both of these on the receiver's function (Lambda checks both for Function URLs made since October 2025):

  ```json
  [
    {
      "Effect": "Allow",
      "Action": "lambda:InvokeFunctionUrl",
      "Resource": "<the receiver's function ARN>",
      "Condition": { "StringEquals": { "lambda:FunctionUrlAuthType": "AWS_IAM" } }
    },
    {
      "Effect": "Allow",
      "Action": "lambda:InvokeFunction",
      "Resource": "<the receiver's function ARN>",
      "Condition": { "Bool": { "lambda:InvokedViaFunctionUrl": "true" } }
    }
  ]
  ```

- The receiver checks who called: AWS lets every principal of its account whose policy allows it invoke the URL, e.g. an admin, and passes the caller in the event (`requestContext.authorizer.iam.userArn`, for a role `arn:aws:sts::<account>:assumed-role/<role name>/<session>`). The [aws-ses-mailer](https://github.com/inouiw/madAuth-webhooks/tree/main/aws-ses-mailer) accepts only madAuth's role, whose ARN it gets as `MADAUTH_ROLE_ARN`.
- The two AWS SDK packages it takes are loaded only then: `@smithy/signature-v4` and `@aws-sdk/credential-provider-node`. The Lambda bundle and the Docker image have them; with the npm package elsewhere, install them next to madAuth.

The [AWS template](../deploy/aws/README.md) sets this up for a receiver in the same account.

## Sessions

A session has two lifetimes: how long your backends trust it, and how long the user stays signed in. They are separate, so the first can be short without making users sign in again.

Signing in sets three cookies:

| Cookie | Lifetime | What it is |
| --- | --- | --- |
| `madauth_session` | `SESSION_TTL` (8 hours) | The session token, a signed JWT. Your backends verify it without asking madAuth. HttpOnly. |
| `madauth_renewal` | `SESSION_RENEWAL_TTL` (30 days) | The renewal token. It gets a new session token when the old one has expired or is about to. HttpOnly, and only sent to the madAuth server: its path is `/auth`, and it has no domain even with `COOKIE_DOMAIN`. Your backends never see it. |
| `madauth_session_expires` | `SESSION_RENEWAL_TTL` | When the session token expires, in seconds since 1970, for the web library. Scripts can read it; it holds no secret. |

**Renewal.** `GET /auth/session` renews the session when its token is missing, has expired or has passed half of its lifetime, if the request carries a valid renewal token. Before it does, the server checks again: the user still exists, no password reset happened since, and which [claims](#claims) they have now. Then it sets all three cookies anew. So a password reset, a deleted account and changed claims reach your backends within `SESSION_TTL` at the latest, while an active user stays signed in.

Each renewal starts the renewal time again: a user who opens your app at least every 30 days stays signed in. Without a visit in that time, they sign in again.

**In the browser**, the web library renews the session when the page loads and when you call `Madauth.sessionReady()`. A page that has been open for hours, or is opened after hours, may hold an expired session token. Wait for the renewal before you call your own backend:

```ts
await Madauth.sessionReady(); // at once while the session is valid, or when nobody is signed in
const response = await fetch('/api/orders');
```

A backend that answers 401 although the user is signed in met a session that expired in between: call `Madauth.sessionReady()` and send the request once more.

**What renewal can't do.** Whoever has both cookies stays signed in until the renewal token expires, the password is reset or the session is [ended](#seeing-and-ending-sessions). A password reset ends every session of the user, also those started with Google. A session token issued by madAuth 0.1 has no renewal token, and one issued by madAuth 0.2 for a Google user belongs to an id that no longer exists: either lasts until it expires, and then the user signs in again.

### Impersonation

A user with the role `impersonate` can use your app as another user for a short time, e.g. to see a problem the way the user who reported it does. An admin gives the role like any other, with [`setClaims`](#claims): `{ "roles": ["impersonate"] }`. The role `admin` alone is not enough; an admin can give it to themselves, which `user.claims_changed` reports.

```ts
await Madauth.impersonation.start({ email: 'ada@example.com', reason: 'Ticket 4711' }); // { isSuccess: true, user, notified }
Madauth.currentUser?.actor; // { id, expiresAt }: who acts, and until when
await Madauth.impersonation.end(); // back in the own session
```

Put `<madauth-impersonation-banner></madauth-impersonation-banner>` at the top of your pages: it shows as whom the person acts and until when, with a button that ends it, and nothing in every other session. See [Styling](styling.md#the-impersonation-banner).

**Who can be impersonated.** Every user but those with the role `admin` or `impersonate`, and those whose address isn't confirmed (`403 user_not_impersonable`).

**Starting** takes a sign-in within the last two minutes (`401 reauth_required`), like other sensitive actions. The user's own sign-in is not asked for, so their second factor is bypassed: who holds the role can read everything the user can. Give it to few people, and require a second factor of them.

**The user is told by e-mail** each time, when `WEBHOOK_EVENTS` includes `email.send_impersonated`. It is sent first, and if your receiver can't take it, the impersonation doesn't start. The reason is optional, at most 200 characters, and stands in the e-mail: write it for the user. The e-mail doesn't say who acts. Without the type, the user isn't told: the answer has `notified: false`, and the server logs a warning. The webhook `user.impersonated` tells your backend who acted as whom, why and when; the server's log has both user ids too.

**In the session**, `sub`, `email` and `claims` are the user's, `act` names the person who acts, and `amr` is `["impersonation"]`, without `auth_time`. A backend that requires `otp` or `passkey` for an action refuses it therefore. Other backends give the person all the rights the user has in your app: check [`user.actor`](#verifying-the-session-in-your-backend) where that is too much.

**madAuth refuses every change** to the account meanwhile (`403 not_while_impersonating`): the password, the address, passkeys, the authenticator app, recovery codes, the phone, providers, API keys, ending other sessions and deleting the account. It also refuses to sign in to other applications as the user (the [OpenID Connect provider](#openid-connect-provider) answers them `access_denied`), to consent to chat apps, to approve devices, and to start another impersonation. The user's methods, sessions, API keys and connections can be seen.

**It ends** after `IMPERSONATION_TTL` (30 minutes by default, an hour at most), whatever is done meanwhile, and before that:

- with `Madauth.impersonation.end()` or the banner's button;
- when the person loses the role, or their own session ends;
- when the user ends it in their list of sessions, where it stands as a support access, resets their password, or gets one of the roles above;
- with `Madauth.signOut()`, which ends the person's own session too: nobody stays signed in.

A page that holds data of the user must not save it once the impersonation is over: `Madauth.sessionReady()` answers `false` when it finds that out, so check its answer before you send a request. The app's other tabs follow when an impersonation starts or ends.

In all cases but the last, the browser is back in the person's own session at the next check (`GET /auth/session`), if that is still there. Their renewal token stays at the browser all the time; the cookie `madauth_impersonation` (HttpOnly, path `/auth`) says next to it whom they act as. As with [every ended session](#seeing-and-ending-sessions), a backend that checks the token offline accepts one already issued until it expires: after `SESSION_TTL`, and never later than the impersonation's end.

### Seeing and ending sessions

Each session has a record in the store, made at the sign-in: its id (`ses_…`, the `sid` of its tokens), the user, when and how they signed in (`auth_time`, `amr`), the browser and the operating system (read from the user agent, by name only, e.g. `Firefox` and `macOS`), the full IP address (see `CLIENT_IP_HEADER` in [Configuration](#configuration)), and when it was made and last renewed. Each renewal checks that the record still exists, and records the device and the time anew. So the list shows where the user is signed in and when each session was last active (within `SESSION_TTL`: a session is renewed at most every half of it).

- **The user** lists them with `Madauth.sessions.list()` (`GET /auth/sessions`; the current one first, marked `current`), and ends one with `Madauth.sessions.end(id)` or every other one with `Madauth.sessions.endOthers()`; this browser then goes on with new cookies for the same sign-in. Ending takes a sign-in within the last two minutes, like changing a method (`401 reauth_required`), so a session someone took over can't end the user's own. Ending the current one signs this browser out. `Madauth.showManageSignInMethodsDialog()` shows them under "Sessions".
- **An admin** lists a user's sessions with `Madauth.admin.sessions.list(userId)` and ends one, or with `'all'` every one, with `Madauth.admin.sessions.end(userId, id)`: the way to sign a user out everywhere without [resetting their sign-in](#resetting-a-users-sign-in). See [Ending a user's sessions](#ending-a-users-sessions).

Ending all of them raises the user's session version as well, so more ends at once: every session the madAuth server checks (`GET /auth/session`), with or without a record (also one from before madAuth 0.7.5), every sign-in that waits for its second step, and the refresh tokens of the applications that sign in with madAuth as their [OpenID Connect provider](#openid-connect-provider) (their access tokens work until they expire, 15 minutes). API keys stay. Your backends accept a session token until it expires (`SESSION_TTL`), as after a password reset, unless they keep a list of ended sessions.

**At most 50 sessions per user.** A new session beyond them ends the one with the oldest activity (`user.session_ended` with `reason: limit`; [impersonations](#impersonation) don't count), so a client that signs in again and again without keeping its cookies doesn't pile up sessions. The limit is fixed.

**An ended session stops at its next renewal**, so within `SESSION_TTL` (8 hours) at the latest: its record is gone, so the renewal fails, the cookies are cleared, and the web library sees nobody signed in. Until then its session token is valid, and your backends, which check it without asking madAuth, accept it; madAuth itself refuses it every change that takes a recent sign-in at once (`401 reauth_required`). A backend that needs it to stop sooner keeps its own list of ended sessions: the [`user.session_ended`](#webhooks) webhook names each ended session (`session.id`, the `sessionId` of the [verified user](#verifying-the-session-in-your-backend)), with `by` when an admin ended it, and the backend refuses those until `SESSION_TTL` after the event. This is madAuth's counterpart of OpenID Connect's back-channel logout.

**Records go when a session ends**: when it is ended, at a sign-out (`POST /auth/logout`), when a new sign-in at the same browser replaces it, and with a password reset or change (the other sessions), a [reset of the sign-in](#resetting-a-users-sign-in) or the deletion of the user. Nothing is kept of an ended session. An expired session's record goes at the user's next sign-in, by [DynamoDB's TTL](#dynamodb), and in the SQL stores (SQLite, Postgres, MySQL, MariaDB) at most once an hour with a sign-in. The IP address and the device are personal data: name them in your privacy policy.

**Sessions from before madAuth 0.7.5** have no record: their tokens have no `sid`. Their next renewal makes one (with the time and the methods of the sign-in, and the device of the renewal) and gives them a `sid`, so nobody is signed out by the upgrade. Until then they aren't listed and can't be ended one by one; ending all of a user's sessions (the user's "all others" or the admin's `'all'`) ends them, by the session version.

## Claims

Claims are what admins attach to a user, as a JSON object, e.g. `{ "roles": ["admin"], "plan": "pro" }`. madAuth puts them into the session, so your app and your backends can tell what a user may do or has. What a claim means is up to you; madAuth only knows two roles in `claims.roles`: `admin`, which may manage claims and settings, and [reset a user's sign-in](#resetting-a-users-sign-in), and `impersonate`, which may [use the app as another user](#impersonation).

- Claims belong to the **user**, whichever way they sign in: with Google as well as with a password.
- The session carries them as `claims` (a `claims` claim in the JWT). `createSessionVerifier` returns them as `user.claims`, and the web library as `Madauth.currentUser.claims`. A user without claims has no `claims` field.
- A claims object has at most 1024 bytes as JSON, in UTF-8 (so a character such as "é" counts twice, "€" three times): claims travel in every session and twice in the webhook call `user.claims_changed`, which must fit what AWS KMS signs (see [The size of a call](#the-size-of-a-call)). Claims stored under the former limit of 2048 characters stay as they are, in the sessions too; setting them again takes the new limit. Its keys are names: letters, digits and `_`, starting with a letter, at most 64 characters. `roles`, if present, is a list of role names: lower-case letters, digits, `-` and `_`, starting with a letter, at most 32 characters, at most 20 of them. Other values can be anything JSON carries.

**Admins manage claims** from your app with the web library, or with the HTTP API:

```ts
await Madauth.admin.setClaims('ada@example.com', { roles: ['editor'], plan: 'pro' }); // replaces her claims; {} removes them
const result = await Madauth.admin.getClaims('ada@example.com'); // { isSuccess: true, userId: 'usr_…', claims: { … } }
```

Whether the caller is an admin is asked from the store each time, not read from their session, so a removed `admin` role stops counting at once.

A program calls the admin API with an admin's [API key](api-keys.md#on-madauths-admin-api) instead of a session (`Authorization: Bearer madauth_…`), limited to the key's scopes, one per admin task, e.g. `madauth:claims:read`.

**When a change shows.** The claims of a session token are from the moment it was issued. The madAuth server reads them again whenever the app checks the session (`GET /auth/session`, e.g. on page load) and at every [renewal](#sessions), and issues a new session token if they changed. Your own backends, which verify the token offline, see the change from that moment, and after `SESSION_TTL` at the latest.

### The first admin

Set `INITIAL_ADMIN_EMAIL` to your address, like every other variable: in `.env` (`init` asks for it), in the container's environment, or on AWS in `cdk.json` (see [`deploy/aws`](../deploy/aws/README.md#3-configure-and-deploy)). When the user with that address signs in and the address is proven (confirmed by e-mail, or verified by Google or GitHub; a sign-up nobody finished gets nothing), madAuth adds `admin` to their `roles`, keeps their other claims, and tells your webhook: `user.claims_changed` with `by: "INITIAL_ADMIN_EMAIL"`. Their session carries the role from that sign-in on; a user who is signed in already when you set the variable gets it at their next sign-in. See [`admins.ts`](../packages/server/src/admins.ts).

- **Once per value.** madAuth records in the settings which values it applied, and the write decides, so two sign-ins at once apply a value once. A value that was applied does nothing afterwards, also when it names someone who is no longer an admin, or no longer a user: from then on, roles are managed through the admin API only. A new value applies again: that is the way back in when no admin is left, or the only one is locked out.
- **Existing admins keep their role**: it is stored in their claims. A deployment without an admin sets the variable.
- **No admin takes the role from themselves.** The admin API refuses to take `admin` from the admin who calls it, and an admin can't delete their own account while they have the role (`403 own_admin_role`): another admin has to. So a lone admin keeps the role. Give a second user the role, so that one admin can help the other, e.g. [reset their sign-in](#resetting-a-users-sign-in). Two admins who take the role from each other at the same moment can still leave no admin; then set a new `INITIAL_ADMIN_EMAIL` value.

### Enterprise connections

A company that uses your app can sign its people in with its own identity provider (Okta, Microsoft Entra ID, Google Workspace, Keycloak…). The connection is an OpenID Connect provider with the company's e-mail domains:

```ts
await Madauth.admin.addProvider({
  kind: 'oidc', id: 'acme', name: 'Acme', issuer: 'https://acme.okta.com', clientId, clientSecret,
  domains: 'acme.com acme.de', // what follows the "@"
});
await Madauth.admin.setMethod('acme', { allowAsSignInMethod: true, secondFactor: 'none' });
```

or in the [admin dialog](#providers) with "Add a provider" → "Enterprise connection". The company registers madAuth at its identity provider with the redirect URI `<MADAUTH_ISSUER>/auth/providers/<id>/callback` and gives you the issuer, the client ID and the client secret.

- **The address first.** Once a connection is on, the sign-in dialog asks for the e-mail address first, under the buttons of the other providers. An address in a connected domain goes on at the company's identity provider, with the address filled in there (`login_hint`); any other goes on with the other methods. "Other ways to sign in" skips the question. On a server without connections the dialog is as before. A screen of your own uses [`Madauth.sso`](custom-ui.md#enterprise-connections-madauthsso).
- **Only its domains.** The identity provider signs in addresses of the connection's domains and no others. A domain belongs to one connection, and subdomains count only when listed. There is no DNS check: make sure the domains are the company's.
- **Existing users** with the same, confirmed address sign in to their account. One whose address was never confirmed is refused (`sso_account_unconfirmed`).
- **New users** get an account at their first sign-in. With `signUp: false`, only existing users come in (`sso_sign_up_disabled`).
- **The start link**, `startUrl` in `listProviders()`: `<MADAUTH_ISSUER>/auth/providers/<id>/start` signs in with the connection from anywhere, e.g. from a tile on the company's dashboard. It ends at the `loginUrl` of the settings, else at your app's `/`. It takes the parameters of a [third-party initiated login](https://openid.net/specs/openid-connect-core-1_0.html#ThirdPartyInitiatedLogin): `iss`, `login_hint` and `target_link_uri` (a page of `ALLOWED_ORIGINS`), as a GET.
- **Changing it:** the name, client ID and secret, `scopes`, `domains` and `signUp`. The issuer and the id stay. A provider without domains can't get any later: remove it and add it again with the same id, the same issuer and its domains, and its users' accounts stay.
- **The method** is the connection's id, as for every provider: in `amr` and in the webhooks' `method`. There can be 50 connections beside the 20 other providers, with 20 domains each.
- **For Microsoft Entra ID,** the issuer is `https://login.microsoftonline.com/<tenant id>/v2.0` (never `common`), and the app registration should add the optional claims `email` and `xms_edov` to the ID token. **For Google Workspace,** it is `https://accounts.google.com`.

An address counts without `email_verified`, and never when the provider says it isn't verified. The users keep their other methods, and the connection has its own policy for a second factor. Read [Enterprise connection security](enterprise-security.md) before you add one. SAML 2.0 is still open ([#51](https://github.com/inouiw/madAuth/issues/51)).

Code: [`enterprise.ts`](../packages/server/src/enterprise.ts), [`routes/enterprise.ts`](../packages/server/src/routes/enterprise.ts).

## Sign-in methods

madAuth has these methods, named by these ids in the settings:

| Id | Method | In the web library |
| --- | --- | --- |
| `google` | Google sign-in (One Tap / FedCM, the redirect flow, or an ID token the app obtained itself) | `GoogleFedcm`, `GoogleRedirect`, `Madauth.google` |
| `github` | [GitHub sign-in](github-security.md) (the redirect flow) | `GitHub`, `Madauth.github` |
| `microsoft` | [Microsoft sign-in](microsoft-security.md) (the redirect flow), once an admin added it | `Madauth.provider('microsoft')` |
| `facebook` | [Facebook sign-in](#facebook-setup) (the redirect flow), once an admin added it | `Madauth.provider('facebook')` |
| `x` | [X sign-in](#x-setup) (the redirect flow), once an admin added it | `Madauth.provider('x')` |
| the provider's id, e.g. `gitlab` | An [OpenID Connect provider](#openid-connect-provider-setup) an admin added (the redirect flow), also of a preset ([GitLab](#gitlab-setup), [LinkedIn](#linkedin-setup), [Slack](#slack-setup)) | `Madauth.provider(id)` |
| `password` | E-mail & password | `Password`, `Madauth.password` |
| `email-link` | The passwordless [e-mail link](email-link-security.md) (the address, then the link or the code from the e-mail) | `EmailLink`, `Madauth.emailLink` |
| `passkey` | [Passkeys](#passkeys) (WebAuthn): on their own, and as a second factor | `Passkey`, `Madauth.passkey`, `Madauth.showSetUpPasskeyDialog()` |
| `authenticator` | The [authenticator app](#authenticator-app): on its own (the e-mail address and a code from the app), and as a second factor | `Authenticator`, `Madauth.authenticator`, `Madauth.showSetUpAuthenticatorDialog()` |
| `sms` | [SMS codes](sms-security.md): a second factor only | `Madauth.sms`, `Madauth.showSetUpSmsDialog()` |

Which methods the server can offer: Google, GitHub and the OpenID Connect providers when they are [providers](#providers) in the store, the webhook that sends the e-mails for password sign-in, for the e-mail link and for sign-up with the app or a passkey alone, and `sms.send_code` for SMS codes; the app and passkeys need nothing but the store. Which of them are on is a setting in the database that admins change while the server runs, at once and for every instance: the list of the methods that are on, each with two settings, both always given. A method that is not in the list is off.

| Setting | Values | |
| --- | --- | --- |
| `allowAsSignInMethod` | `true`, `false` | Whether the method signs a user in on its own. Google, GitHub, the OpenID Connect providers, password and the e-mail link always do (`true`), SMS codes never (`false`). The authenticator app and passkeys either sign in on their own (`true`), or are only a second factor (`false`). |
| `secondFactor` | `none`, `optional`, `required` | Whether a sign-in with the method asks for a second factor; `none` for a method that does not sign in, and for the app, which is a second factor itself. |

| `secondFactor` | |
| --- | --- |
| `none` | The method signs in on its own. |
| `optional` | A user who has a second factor (a passkey, the app, a phone) is asked for it after this method; a user with none signs in as before. Setting a factor up never makes an account weaker. |
| `required` | Everyone is asked for a second factor. A user with none sets one up at their next sign-in, before they are in: a passkey, the app or a phone, whichever are on. |

The second factors are passkeys, the app and SMS codes: each one is a second factor when its method is on, whether or not it also signs in on its own. A policy other than `none` needs one of them on, other than the method itself: a passkey is no second factor of a passkey sign-in. When a user has several, the sign-in asks for the one they prefer (`Madauth.secondFactor.setPreferred`, or the select in the methods dialog), otherwise for the first of passkey, app and phone, and the dialog offers the switch.

A user can have [several sign-in methods](sign-in-methods.md): the one they signed up with, and those they added while signed in. Each of them signs the user in while the settings allow it as a sign-in method. So allowing the app or passkeys as a sign-in method lets every user who has one sign in with it alone, also those who set it up as a second factor: that is the admin's decision, and a policy (`authenticator` takes none; `passkey=required`) keeps asking for more.

Until an admin sets the list, a server runs its configured methods Google, GitHub, password and/or the e-mail link, without a second factor, and SMS codes when the webhook sends them; a server that only has the webhook runs the authenticator app alone. Passkeys and the app are off until they are listed. A list stored by madAuth before 0.6 keeps its meaning, except for the app on its own next to other methods: it is a second factor only until an admin saves the methods again, see [Upgrading](upgrading.md#to-06).

A method that is off is not shown by the web library (`GET /auth/config` reports it as `null`), and its routes answer `403 method_disabled` (the `start` and `callback` routes of the redirect flows send the browser back to the app with `madauth_error=method_disabled` instead, since it is on its way there); a sign-in that was between its two steps ends too. Existing sessions continue. At least one method that creates users stays on: Google, GitHub, an OpenID Connect provider, e-mail & password, the e-mail link, or the app or passkeys allowed as a sign-in method on a server whose webhook confirms addresses (on another server, the app or passkeys alone would let in only the users who have one).

From your app with the web library, or with the HTTP API:

```ts
// The list replaces the old one: what is sent is what is on, each with both settings.
const signIn = (secondFactor: 'none' | 'optional' | 'required' = 'none') => ({ allowAsSignInMethod: true, secondFactor });
const secondFactorOnly = { allowAsSignInMethod: false, secondFactor: 'none' } as const;
await Madauth.admin.setSettings({
  methods: { google: signIn(), github: signIn('optional'), password: signIn('optional'), 'email-link': signIn('required'), passkey: signIn(), authenticator: secondFactorOnly, sms: secondFactorOnly },
});
const result = await Madauth.admin.getSettings();
// { isSuccess: true, methods: { google: { configured, enabled, allowAsSignInMethod, secondFactor }, github: { … }, … } }
```

To switch one method on or off without sending the whole list, `setMethod` changes only its entry, so what another admin changes meanwhile stays (`POST /auth/admin/settings/method`):

```ts
await Madauth.admin.setMethod('gitlab', { allowAsSignInMethod: true, secondFactor: 'optional' });
await Madauth.admin.setMethod('gitlab', null); // off
```

## Password rules

The rules for new passwords, at sign-up, at a reset and when a user adds a password, are a setting too, so admins change them while the server runs and the ready-made bundles need no code for them:

| Rule | Default | |
| --- | --- | --- |
| `minLength` | `8` | The fewest characters, from 1 to 128. A password has at most 256. |
| `minScore` | `2` | How hard to guess it must be, 0 to 4, as [zxcvbn-ts](https://zxcvbn-ts.github.io/zxcvbn/) rates it: `0` checks the length only, `2` refuses common passwords and simple patterns, `3` asks for noticeably stronger ones. |

The rating knows about 49,000 common passwords, keyboard patterns (`qwertz`), repeats and sequences, dates, l33t (`P@ssw0rd`) and passwords close to these, and counts the user's e-mail address and name as easy to guess. It runs inside madAuth: the password goes nowhere. `password1234` and `summer2024` score 1, `Sommer2024!` 3, `correct horse battery` 4. There are no rules like "one digit and one symbol", see [Password security](password-security.md#password-rules).

```ts
// What is left out takes its default.
await Madauth.admin.setSettings({ password: { minLength: 10, minScore: 3 } });
const result = await Madauth.admin.getSettings();
// { isSuccess: true, methods: { … }, password: { minLength: 10, minScore: 3 } }
```

The web library gets the rules with the configuration, as `Madauth.password.policy`, for the hint under the field. The dialog shows a strength meter under a new password, rated with the same zxcvbn-ts options, so it says before sending whether the server will accept the password; it loads zxcvbn-ts (about 220 kB compressed) only when the user starts typing one. A password that breaks them is answered `400 weak_password`, with `minLength` (too short) or `minScore` (too easy to guess) next to the English `message`, so the dialog can say it in the user's language. The rules apply to new passwords only: existing ones keep working.

## Authenticator app

The authenticator app (TOTP, RFC 6238: Google Authenticator, 1Password, Microsoft Authenticator and the like) needs no configuration beyond the store; `AUTHENTICATOR_ISSUER` only sets the name the app shows next to the account (and the one the browser shows for a new passkey). What it does is the [sign-in policy](#sign-in-methods) above.

**Setting it up.** A signed-in user calls `Madauth.showSetUpAuthenticatorDialog()` (within two minutes of signing in, like every [sensitive change](sign-in-methods.md#only-within-two-minutes-of-signing-in)) (a custom screen: `Madauth.authenticator.startSetup()` and `confirmSetup()`). The server makes a new secret and the web library shows it as a QR code (an `otpauth://` URI) and as text; the first code from the app proves the setup. The user then gets ten recovery codes to save, each good for one sign-in without the app. A new setup replaces an earlier app and its recovery codes, so it takes a current code from the old app (or a recovery code) first, like removing it. With a `required` policy, a user without the app is taken into the setup at their next sign-in, before they are in. A sign-up with the app alone (`Madauth.authenticator.signUp`; the server must confirm addresses by e-mail) confirms the address first and then sets the app up.

**Signing in.** After a method whose policy asks for it, the server answers `401 authenticator_required` (or `second_factor_setup_required`, with the `factors` the user can set up) instead of a session and sets a ten-minute challenge cookie; the dialog asks for the code, and `POST /auth/authenticator/verify` finishes the sign-in. With the app allowed as a sign-in method, `POST /auth/authenticator/signin` takes the e-mail address and a code, for every user who has the app. A recovery code works wherever a code does, once; `user.recovery_code_used` tells your webhook how many are left.

**Removing it.** `Madauth.authenticator.remove(...)` and `newRecoveryCodes(...)` take a current code from the app or a recovery code, so a stolen session can't switch the protection off; while any method's policy is `required`, the app can only go if the user keeps another second factor, a passkey or a phone for [SMS codes](#sms-codes) (`403 required_by_policy`), and it can't go as the user's last way to sign in (`403 only_method`; they add another method, or delete the account). Deleting the account takes a code as well once the app is set up, while the app is on. A user who lost both the phone and the recovery codes needs an admin, who [resets their sign-in](#resetting-a-users-sign-in).

The session says how it was authenticated: `amr` is `["pwd", "otp"]`, `["google", "otp"]`, `["github", "otp"]`, `["email", "otp"]` or `["passkey", "otp"]` after the second step and `["otp"]` for the app alone, as `user.amr` in the web library and in [`createSessionVerifier`](#verifying-the-session-in-your-backend). A backend can require `otp` before a sensitive action.

The secrets are stored encrypted by the [key service](#signing-key): a copy of the database alone gives no codes. Rotating the signing key keeps them working (see [Rotating the signing key](#rotating-the-signing-key)); replacing it with an unrelated key makes every enrolled app stop working until it is set up again. See [Authenticator app security](authenticator-security.md) for the rules in detail.

## SMS codes

With `sms` among the [sign-in methods](#sign-in-methods) and a webhook that sends `sms.send_code`, a code sent to the user's phone is a second factor next to the app, for the methods whose policy asks for one. It is never a sign-in method of its own: a phone is added to an account that has a first factor.

**Setting it up.** A signed-in user calls `Madauth.showSetUpSmsDialog()` (a custom screen: `Madauth.sms.setUp({ phone })` and `confirmSetup({ code })`): the server sends a code to the number, and the code confirms it; nothing is stored before. The number must be given with the country code and is kept in E.164 form; madAuth shows only its beginning and last two digits. Replacing the number takes a code sent to the current one first (`Madauth.sms.send()`, then `setUp({ phone, code })`), like removing it. With a `required` policy, a user without any factor can add a phone at their next sign-in instead of the app.

**Signing in.** After the first step, a user with only a phone gets `401 sms_required`; one with the app and a phone gets `authenticator_required` with `factors: ["authenticator", "sms"]` and can switch (a passkey comes first: `passkey_required`). The SMS goes when the client asks for it (`POST /auth/sms/send` with the challenge cookie), and `POST /auth/sms/verify` finishes the sign-in with `amr` ending in `sms`. One SMS per minute goes to a user (`429 too_soon`); a code lives ten minutes.

**Removing it.** `Madauth.sms.remove({ code })` takes a code sent to the number (`Madauth.sms.send()` while signed in). While a policy is `required`, the phone can only go if the user keeps another second factor, the app or a passkey (`403 required_by_policy`). A user who lost the phone needs an admin, who [resets their sign-in](#resetting-a-users-sign-in). Deleting the account takes no SMS code (only the app protects the deletion). See [SMS code security](sms-security.md) for the rules in detail.

## Passkeys

A passkey (WebAuthn) signs in with the device's screen lock: a fingerprint, the face, or a PIN, which the device checks before it signs; the private key never leaves the device or the user's password manager, and it only answers the site it was made for, so it can't be phished. With `passkey` among the [sign-in methods](#sign-in-methods), passkeys need no configuration but, optionally, the domain they belong to:

- `PASSKEY_RP_ID` (optional): the domain of the passkeys, e.g. `example.com` for apps on `example.com` and its subdomains. Without it, a passkey belongs to the host of the app that made it and works there only. Changing it later makes existing passkeys stop working: set it before users add any. **Users who signed up with a passkey alone and have no other method are locked out by a change** until an admin [resets their sign-in](#resetting-a-users-sign-in) and they sign up again.

**Adding one.** A signed-in user calls `Madauth.showSetUpPasskeyDialog()` (a custom screen: `Madauth.passkey.add({ name })`), within two minutes of signing in: later, `401 reauth_required` asks them to sign in again first, so a session someone took over gives them no passkey of their own. The browser shows its passkey dialog; the passkey is stored with its public key and a name the user can change. With a `required` policy and passkeys on, a user without a second factor can add one at their next sign-in instead of the app or a phone. Every user can have several passkeys: a phone, a laptop, a security key.

**Signing up with one.** With passkeys allowed as a sign-in method and a webhook that confirms addresses (`email.send_verification`), people can sign up with a passkey alone, like with the [authenticator app](#authenticator-app) alone: `Madauth.passkey.signUp({ email, name? })` (`POST /auth/passkey/signup`) sends the confirmation e-mail, and the link or the code (`/auth/email/verify`) leads to the creation of the passkey (`401 passkey_setup_required`, see [The second step](#the-second-step)); the new passkey is the user's sign-in method and signs them in. In the dialog, "Create account" offers it as "Use a passkey instead of a password" (and under the passkey button when there is no password form). With a `passkey` policy that asks for a second factor, the sign-up goes on with its setup. `GET /auth/config` says whether the server offers it (`passkey.signUp`).

**Signing in.** With passkeys allowed as a sign-in method and `new Passkey()` in `Madauth.initialize`, the dialog shows a "Sign in with a passkey" button above all other methods and offers the user's passkeys in the e-mail field's autofill (`Madauth.passkey.signIn()`, with `{ conditional: true }` for the autofill): no address is asked for. The `passkey` policy may ask for a second factor after it, the app or a phone. As a second factor, a passkey comes first: `401 passkey_required`, and `Madauth.passkey.verify()` finishes the sign-in. The session's `amr` is `["passkey"]`, or e.g. `["pwd", "passkey"]` after the second step.

**Removing one.** The user removes a passkey with `Madauth.methods.remove(id)`, within two minutes of signing in; not their last one while a `required` policy has no other second factor of theirs to ask for (`403 required_by_policy`), nor their last way to sign in (`403 only_method`). A user who lost their passkeys needs another method, or an admin, who [resets their sign-in](#resetting-a-users-sign-in); they then sign up again, with a passkey too, and keep their id. There is no recovery by e-mail alone, which would make a passkey-only account only as strong as the inbox. See [Passkey security](passkey-security.md) for the rules in detail.

## A user's sign-in methods

A user signs up with one method and can add more while signed in: a passkey, a password (`Madauth.password.add`), the e-mail link (`Madauth.emailLink.add`), Google or GitHub (their buttons with `purpose: 'link'`), the authenticator app. `Madauth.showManageSignInMethodsDialog()` opens all of this in the dialog: a row for every method and second factor with its status and a button to add, change or remove it, and the recovery codes left, with new ones. See [Several sign-in methods](sign-in-methods.md) for the rules.

## Resetting a user's sign-in

A user who lost every way in, or a second factor they can't sign in without (the app and its recovery codes, the phone for SMS codes, the passkeys), needs an admin. `Madauth.admin.resetSignIn(email)` in the web library (`POST /auth/admin/sign-in/reset`) resets their sign-in, whatever they had:

- Every sign-in method and second factor of the user goes: the password, Google, GitHub, the e-mail link, the authenticator app with its recovery codes, the phone, the passkeys. GitHub's authorization is taken back at GitHub, as when the user removes GitHub or deletes the account; a failure is logged, and the reset goes ahead.
- Every session of the user ends, and every sign-in that waits for its second step (the session version goes up). Their pending confirmation, reset and sign-in links and SMS codes stop working, and wrong codes count from zero.
- The address counts as unconfirmed, so the next sign-up proves the inbox again.
- The user stays: their id (`usr_…`), address, name, claims and roles. Their sign-up stays complete: no second `user.signed_up`.

**With a new address.** A user who lost the inbox too (their domain expired, say) can't [change the address](sign-in-methods.md#changing-the-address) themselves. `resetSignIn(email, { newEmail })` gives them the new one first, unconfirmed, and `user.email_changed` (with `previousEmail` and `by`) comes before `user.sign_in_reset`. The former address is not told: its inbox may be a stranger's now. Another account's address is refused (`409 email_taken`); a sign-up nobody finished for it is dropped.

The user then signs up again with any method that is on, and gets the same id. The rules for a sign-up nobody finished apply: until one proves the address, the latest sign-up wins, and a Google or GitHub sign-in with the address takes the user over. `user.sign_in_reset` tells your webhook, with the admin's address as `by`. There is no command for it: an admin calls it from your app. An admin who resets themselves is signed out. An admin who lost their own way in is reset by another admin. With no admin who can sign in, set a new `INITIAL_ADMIN_EMAIL` value (see [The first admin](#the-first-admin)): the new admin then resets the old one.

**Check who is asking before a reset.** Afterwards the address (the new one, if given) is all it takes: whoever proves it next (with the e-mail, or a Google or GitHub account with the address) gets the account, with its id, your app's data under that id, and its roles, `admin` too. Someone who took over the user's mailbox and asks for a reset gets past the app, the phone and the passkeys that protected it. Confirm that the request comes from the user in a way that doesn't rest on the mailbox alone.

Code: `resetSignIn` in [`users.ts`](../packages/server/src/users.ts), `/auth/admin/sign-in/reset` in [`app.ts`](../packages/server/src/app.ts).

## Ending a user's sessions

`Madauth.admin.sessions.list(userId)` in the web library (`POST /auth/admin/sessions/list`) lists the [sessions](#seeing-and-ending-sessions) of a user, by their id (e.g. from [Searching users](#searching-users)): the device, the IP address and the last activity of each. `Madauth.admin.sessions.end(userId, id)` (`POST /auth/admin/sessions/end`) ends one, and `end(userId, 'all')` every one: the user is signed out everywhere, and keeps their sign-in methods. One ended session stops at its next renewal, within `SESSION_TTL`; `'all'` also raises the session version, which ends the sessions at the madAuth server at once and the user's OpenID Connect refresh tokens too (see [Seeing and ending sessions](#seeing-and-ending-sessions)). Either way and `user.session_ended` tells your webhook, with the admin's address as `by`. Ending takes a sign-in within the last two minutes, like every admin change. Programs call these with an admin's [API key](api-keys.md) with the scopes `madauth:sessions:read` and `madauth:sessions:end`.

To also lock the user out, [reset their sign-in](#resetting-a-users-sign-in) or [delete them](#deleting-a-user): both end the sessions as well.

## Searching users

`Madauth.admin.searchUsers(search)` in the web library (`POST /auth/admin/users/search`) finds users for admins: who has a role, the user with an address, who signed up when, or every user, e.g. for a list on an admin screen. Every filter given must match:

- `role`: users whose `claims.roles` hold the role.
- `email`: the user with this address (exact, ignoring case).
- `signedUpAfter`, `signedUpBefore`: users whose sign-up was complete after or before this time, in milliseconds since 1970. Users whose sign-up is older than madAuth 0.5, which records the time, count from when they were created. A pending sign-up has no time, so it matches neither.
- `pending`: `true` for sign-ups whose address isn't confirmed yet, `false` for complete ones; both without it.

Each user comes with `id`, `email`, `name`, `emailVerified`, `claims`, `methods` (their sign-in methods and second factors, e.g. `["passkey", "password"]`), `signedUpAt` (`null` while pending) and `pending`. A page holds at most `limit` users (1 to 100, default 50), in no particular order. With a `cursor` in the answer, there may be more: pass it in the next search. A search reads at most a thousand users per call, so a page may hold fewer users than `limit`, or none, and still have a cursor. A filter madAuth doesn't have is refused (`400 invalid_search`), so a typo never finds everyone. Programs search with an admin's [API key](api-keys.md) with the scope `madauth:users:read`.

**It reads every user.** Except for an address, which is one lookup, the search reads the users page by page (the adapter's [`scan`](#custom-store-adapter)) and filters them. That works on every store and needs no index, but its cost grows with the number of users. On DynamoDB a scan reads the whole table, the sign-in methods and pending links too, strongly consistent: 10,000 users are about 40,000 items, read in a second or two for a fraction of a cent. That is fine for admins now and then, not for a page every visitor opens.

**What it finds is for showing.** It may be outdated by the time it is shown. Of a search through several pages, each user who exists all along is in it once; one who signs up or is deleted meanwhile may be in it or not. No rule relies on it: e.g. that an admin can't take their own role is checked when the claims are set.

Code: [`user-search.ts`](../packages/server/src/user-search.ts).

## Deleting an account

`Madauth.deleteAccount()` in the web library (`POST /auth/account/delete`) lets a signed-in user delete their account:

- The user is deleted with all their sign-in methods (the password, the Google account, the GitHub account, the authenticator app with its recovery codes, the e-mail link, the phone number), their claims, and their pending confirmation, reset and sign-in links and SMS codes. The session proves who they are, whichever way they signed in.
- Once the user has an authenticator app, and while the app is on (a policy asks for it, or it signs in on its own), the request needs a current code from it or a recovery code (`Madauth.deleteAccount({ code })`; `401 code_required` without one): like removing the app, so a stolen session can't destroy the account.
- If the user had a Google account, the answer is `200 { googleSub }` (otherwise `204`). With `GoogleFedcm`, the web library revokes the app's access to that Google account by its id (`google.accounts.id.revoke`): the app leaves their connected apps at Google, and the Google button says "Sign in with Google" again instead of "Continue as …". A user without a Google account is never sent to Google.
- If the user had a GitHub account, the server revokes the OAuth App's authorization at GitHub with the access token it kept from their last sign-in (`DELETE /applications/{client_id}/grant`): madAuth leaves their authorized apps. This is best effort: when GitHub can't be reached or refuses, the deletion goes ahead and the server's log says so; the user can then remove the app under GitHub → Settings → Applications.
- The session cookie is cleared, and `user.deleted` is sent to the webhook if it is in `WEBHOOK_EVENTS`, with the user as the session held them.
- A user with the role `admin` can't delete their account (`403 own_admin_role`): another admin takes the role from them first, see [The first admin](#the-first-admin).

Delete the user's data in your own backend first, while the user is still signed in. Sessions on other devices end when the app next checks them; your own backends accept them until they expire (see [Password security](password-security.md#sessions)).

## Deleting a user

`Madauth.admin.deleteUser(email)` in the web library (`POST /auth/admin/users/delete`) lets an admin delete a user for good, as if they never signed up, e.g. a test account, or a user who asks for it and can't sign in:

- The user is deleted as when they [delete their account](#deleting-an-account): with all their sign-in methods, their claims, their API keys and their pending confirmation, reset and sign-in links and SMS codes. GitHub's authorization is taken back at GitHub (best effort, as there). Google's access is not: that takes the user's browser (`google.accounts.id.revoke`), so the app stays in their connected apps at Google until they remove it.
- Their sessions end when their app next checks them; your own backends accept them until they expire, as after a deletion by the user.
- The address can sign up again, as a new user: a new id (`usr_…`), no claims, and `user.signed_up` again.
- `user.deleted` tells your webhook, with the admin's address as `by` (and `byApiKey` when a key made the call): that is where your app deletes its own data of the user, which madAuth doesn't know. Or delete it first and then call madAuth, as a script that cleans up both does.
- Not for a user with the role `admin` (`403 forbidden`), nor for the admin who calls it (`403 own_admin_role`): another admin takes the role first, see [The first admin](#the-first-admin).
- Like every admin change, it needs a sign-in within the last two minutes (`401 reauth_required`). Programs call it with an admin's [API key](api-keys.md) with the scope `madauth:users:delete`, which needs none.

It can't be undone. Check the address first, e.g. with [Searching users](#searching-users).

Code: `/auth/admin/users/delete` in [`app.ts`](../packages/server/src/app.ts), `deleteById` in [`users.ts`](../packages/server/src/users.ts).

## Custom store adapter

Users are stored through a `StoreAdapter`. madAuth does all the security work (hashing, throttling, single-use links); an adapter only stores records. It has six methods:

```ts
interface StoreAdapter {
  create(model: string, data: Row): Promise<boolean>; // false, writing nothing, if a unique value or primary key exists
  findOne(model: string, where: Where): Promise<Row | null>;
  findMany(model: string, where: Where, opts?: { limit?: number }): Promise<Row[]>;
  update(model: string, where: Where, patch: Row): Promise<number>; // records changed; 0 if a unique value in patch is another record's
  delete(model: string, where: Where): Promise<number>; // records deleted; must be exact under concurrency
  scan(model: string, opts: { after?: string; limit: number }): Promise<Row[]>; // a page of all records of the model
  deleteExpired?(model: string, now: number): Promise<number>; // optional: deletes the records whose `expiry` field is at or before now
}
// Row: { field: string | number | boolean | null }. Where: every field equals the value (null: is empty).
```

`update` may change a **unique** field (since schema version 19: a user's `email` when they [change their address](sign-in-methods.md#changing-the-address)): if another record has the new value, it changes nothing and answers 0, as for a `where` that matches nothing. A SQL table's unique index does this with `UPDATE OR IGNORE` (SQLite), the duplicate-key error taken as 0 (MySQL; not `UPDATE IGNORE`, which also cuts off values that are too long) or a `NOT EXISTS` check (Postgres, which also answers 0 for the unique violation of a race). Primary keys and indexed fields are never changed.

`scan` returns a model's records a page at a time, for admins only (it is how [searching users](#searching-users) reads them): at most `limit`, in an order of your choosing that stays the same, starting after the record whose id is `after`, which may have been deleted since. Fewer than `limit` means there are no more. Ordering by the primary key does all of this in SQL (`where id > $after order by id limit $limit`); the DynamoDB adapter scans the table, whose order is fixed, from the key of `after`.

`deleteExpired` is optional. A model with an `expiry` field (`session.expiresAt`, `oidcAuthorization.expiresAt`) has records that are of no use once that time is past; madAuth calls `deleteExpired` for it at most once an hour per instance, so the records of users who never come back go too (`delete from madauth_session where expires_at <= $now`). A store that deletes them by itself, like DynamoDB with its TTL, doesn't need it.

The models and their fields are in `madauthSchema` (exported by `@madauth/server`): `user`, `account` (one per sign-in method of a user), `verification`, `setting`, `recoveryCode`, `apiKey`, `session` and the OpenID Connect provider's. The schema says nothing about how records are stored, so it fits any database. For SQL databases there are helpers: rows use the schema's camelCase field names, while the SQL tables use `madauth_<model>` and snake_case columns (`madauth_recovery_code`; `tableName()` and `columnName()` convert), and `createTablesSql()` creates them. Print the SQL to create the tables:

```bash
npx @madauth/server schema --dialect postgres
```

`mysql` (also for MariaDB) and `sqlite` work as well. Strings must be compared exactly, with case, accents and trailing spaces; the MySQL output sets a collation that does. The built-in SQLite, [Postgres](#postgres), [MySQL](#mysql-and-mariadb) and [D1](#cloudflare-d1) adapters ([`sqlite.ts`](../packages/server/src/store/sqlite.ts), [`postgres.ts`](../packages/server/src/store/postgres.ts), [`mysql.ts`](../packages/server/src/store/mysql.ts), [`d1.ts`](../packages/server/src/store/d1.ts)) use only this public API, so they are complete examples for other SQL databases. The DynamoDB adapter ([`dynamodb.ts`](../packages/server/src/store/dynamodb.ts)) is one for a database without SQL.

### Schema versions

`madauthSchema.version` increases when a madAuth release adds a model or a field. The built-in SQLite, Postgres, MySQL and D1 adapters upgrade their database by themselves. For your own SQL tables, print the changes since the version they were created for and run them before you deploy the new madAuth version:

```bash
npx @madauth/server schema --dialect postgres --from 1
```

| Version | Change |
| --- | --- |
| 2 | `user.wrongCodes`: wrong e-mail codes in a row, see [Password security](password-security.md#links-and-codes-in-e-mails). Number, starts at 0. |
| 3 | New model `role`: the roles of an e-mail address. A new table; existing ones don't change. |
| 4 | Every user is stored, with their [claims](#claims): `user.claims` (JSON string, empty without claims) and `account.email` (the address the provider reported, e.g. Google's; empty for passwords). New model `setting` (the [sign-in methods](#sign-in-methods)). The `role` table is dropped: roles are a claim now, set them again (the first admin with [`INITIAL_ADMIN_EMAIL`](#the-first-admin), the others with the admin API). |
| 5 | The [authenticator app](#authenticator-app): `account.lastUsedStep` (the time step of the last accepted code, so a code works once; number, starts at 0), `account.setupId` (the setup the secret came from; empty for other accounts) and the new model `recoveryCode` (a user's recovery codes, by their keyed hash, each with the `setupId` it belongs to; a record goes when its code is used). |
| 6 | [SMS codes](#sms-codes): `account.phone` (the number of an `sms:` account in E.164 form; empty for other accounts) and `user.lastSmsAt` (when the last SMS went to the user, so at most one per minute goes; empty before the first). |
| 7 | One sign-in method per user, and when a sign-up was complete: `account.primaryUserId` (the user's id on the account they sign in with, empty for a second factor; **unique**, so an adapter must refuse a second record with the same value while allowing many empty ones), `account.secondFactor` (true for an authenticator app that is a step of the user's method and for SMS codes, false for a sign-in method) and `user.signedUpAt` (when the user's first session started, 0 until then; it makes [`user.signed_up`](#webhooks) go once). |
| 8 | [Passkeys](#passkeys) and [several sign-in methods per user](sign-in-methods.md): `account.name`, `account.credentialId`, `account.signCount`, `account.transports`, `account.lastUsedAt` and `account.rpId` (the domain the passkey belongs to; all empty for other accounts). `account.primaryUserId` now marks the account a user signed up with (unique still), and the accounts they added later have none. |
| 9 | [Sign-up with a passkey alone](#passkeys): `user.signUpMethod`, the method the user's pending sign-up confirms the address for (`password`, `authenticator` or `passkey`; string, empty before; `totp`, the app's id before it was named `authenticator`, is read as `authenticator`). Each sign-up that sends a confirmation e-mail sets it, and the confirmation reads it. |
| 10 | New model `apiKey`: the users' [API keys](api-keys.md), each with its `userId` (indexed), `hash` (the SHA-256 of the key; **unique**), `name`, `scopes` (separated by spaces), `createdAt`, `expiresAt` (empty: never) and `lastUsedAt` (0: never). A new table; existing ones don't change. |
| 11 | `user.preferredSecondFactor`: the second factor the user wants to be asked for first (`authenticator`, `passkey` or `sms`; empty: the usual order). Records from before read as empty. |
| 19 | [Changing the address](sign-in-methods.md#changing-the-address): `verification.email` (the new address a `change` link or code is for; empty for other links). `update` may now change a unique field, see [Custom store adapter](#custom-store-adapter): a custom adapter that refused it must allow it. |
| 18 | [Chat apps and other third-party clients](#chat-apps-and-other-third-party-clients): `oidcCode.resource` and `oidcRefreshToken.resource` (the resource the access tokens are for, their `aud`; empty: the client's ID), and the new models `oidcConsent` (a user's consent for a third-party client: `userId` (indexed), `clientId`, `name`, `scope`, `sessionVersion`, `createdAt`, `updatedAt`, `lastUsedAt`) and `oidcAuthorization` (an authorization that waits for the user's consent: `userId` (indexed), `clientId`, `clientName`, `logoUri`, `params` as JSON, `scope`, `expiresAt`, an `expiry` field). |
| 17 | `user.codesLockedUntil` and `user.codeLocks`: when the lock that 10 wrong e-mail codes in a row put on the user's codes lifts, and how many such locks there were since a link or a right code was used (numbers; empty: never locked). See [Password security](password-security.md#links-and-codes-in-e-mails). |
| 16 | [Sessions](#seeing-and-ending-sessions): the new model `session` (a session at a browser, by its id, with `userId` (indexed), `sessionVersion`, `authTime`, `amr`, `ip`, `browser`, `os`, `createdAt`, `renewedAt` and `expiresAt`). `expiresAt` is the schema's first `expiry` field: an adapter may delete such a record once the time is past (the DynamoDB adapter gives its items a `ttl`), and can offer the optional `deleteExpired`, which madAuth calls now and then. A new table; existing ones don't change. |
| 15 | [RS256 ID tokens](#rs256-id-tokens): `oidcClient.idTokenAlg` (the algorithm of the application's ID tokens, `ES256` or `RS256`; empty: ES256). |
| 14 | The [token exchange](#native-apps): `oidcClient.tokenExchange` (whether the application may exchange a Google ID token for tokens; empty: no) and the new model `oidcNonce` (a native app's nonce, by its SHA-256, with its `clientId` (indexed) and `expiresAt`; the record goes when the nonce is used). |
| 13 | The [device authorization grant](#devices-without-a-browser): `oidcClient.deviceFlow` (whether the application may use it; empty: no), `user.wrongDeviceCodes` and `user.wrongDeviceCodeAt` (wrong codes the user typed within ten minutes; empty: none), and the new model `oidcDeviceCode` (a device's pending sign-in, by the SHA-256 of its device code, with the `userCode` (**unique**), the client, the scope, the status, the user it is bound to and the client (both indexed), how they signed in, and when it expires and was last polled). |
| 12 | madAuth as an [OpenID Connect provider](#openid-connect-provider): the new models `oidcClient` (the registered applications: `name`, `secretHash`, the SHA-256 of the secret, empty for a public one; `redirectUris` and `postLogoutRedirectUris` as JSON lists; `createdAt`, `updatedAt`, `updatedBy`), `oidcCode` (the authorization codes, by the code's SHA-256, with `userId` indexed; a record goes when its code is used) and `oidcRefreshToken` (a chain of refresh tokens, with `hash`, the SHA-256 of its token of now, and `clientId` and `userId` indexed). New tables; existing ones don't change. |

Stores without fixed columns need no change: madAuth reads a missing `wrongCodes`, `lastUsedStep` or `lastSmsAt` as 0, and a missing `claims`, `email` or `phone` as empty. Records from before version 9 keep working without being changed: without `signUpMethod`, a pending sign-up is one with a password when the user has a password, else one with the authenticator app, as before. Records from before version 7 keep working without being changed: with both `primaryUserId` and `secondFactor` missing, a password, Google or e-mail link account is the user's sign-in method and an authenticator app is one when the user has none of those (they signed up with it), and a missing `signedUpAt` means the sign-up was complete long ago, so no `user.signed_up` is sent for it. A sign-up from then that was never finished gets `signedUpAt` 0 when it is finished or started again, so its `user.signed_up` comes. Records of the `role` model are simply not read any more.

### Testing your adapter

`@madauth/server/testing` checks an adapter against everything madAuth relies on, e.g. that duplicates are refused and that only one of several concurrent deletes of a record counts. It works with any test runner that has `describe`, `it` and `expect`, and only adds records with fresh IDs, so a shared test database is fine:

```ts
// my-adapter.test.ts
import { describe, expect, it } from 'vitest';
import { storeAdapterContract } from '@madauth/server/testing';
import { createMyAdapter } from './my-adapter.js';

storeAdapterContract({ describe, it, expect }, () => createMyAdapter(process.env.TEST_DATABASE_URL!));
```

### Registering your adapter

Every entry point takes a `store` instead of `DATABASE_URL`. Build and deploy your entry file like any Lambda function, Azure Function, Worker or Node app.

AWS Lambda:

```ts
import { createHandler } from '@madauth/server/lambda';
import { createMyAdapter } from './my-adapter.js';

export const handler = createHandler({ store: createMyAdapter(process.env.MY_DB_URL!) });
```

Azure Functions:

```ts
import { register } from '@madauth/server/azure';
import { createMyAdapter } from './my-adapter.js';

register({ store: createMyAdapter(process.env.MY_DB_URL!) });
```

Node / Docker:

```ts
import { start } from '@madauth/server/node';
import { createMyAdapter } from './my-adapter.js';

await start({ store: createMyAdapter(process.env.MY_DB_URL!) });
```

Cloudflare Workers, where `store` can be a function of the Worker's bindings. It runs once per instance, and a connection opened in one request can't be used in another:

```ts
import { createWorker } from '@madauth/server/cloudflare';
import { createMyAdapter } from './my-adapter.js';

export default createWorker({ store: (env) => createMyAdapter(env.MY_DB_URL as string) });
```

With `createApp`, pass it to `loadConfig`: `createApp(await loadConfig(process.env, { store }))`.

## Verifying the session in your backend

`createSessionVerifier` checks the madAuth session cookie (or an `Authorization: Bearer` token) in any backend that has the Web `Request` API. The public key is fetched from `<issuer>/.well-known/jwks.json` once and then cached.

```ts
import { createSessionVerifier } from '@madauth/server/verify';

const verifySession = createSessionVerifier({ issuer: 'https://auth.example.com' });

const user = await verifySession(request); // or a Cookie header, or the token itself
if (!user) return new Response('Unauthorized', { status: 401 });
console.log(user.id, user.email, user.claims, user.amr); // claims: e.g. { roles: ['admin'] }; amr: e.g. ['pwd', 'otp']
```

`user.sessionId` is the session's id (`ses_…`), which [`user.session_ended`](#webhooks) names: a backend that keeps a list of ended sessions refuses those (see [Seeing and ending sessions](#seeing-and-ending-sessions)). A session from before madAuth 0.7.5 has none until its next renewal.

`user.amr` says how the session was authenticated: `pwd` (password), `google`, `github`, `email` (the [e-mail link](email-link-security.md)), `passkey` (a [passkey](#passkeys), on its own or as the second step), `otp` (the [authenticator app](#authenticator-app), as the second step or on its own), `sms` (a code by SMS as the second step), `impersonation` (not by the user: see below). Require `otp` or `passkey` before a sensitive action if your users have them.

`user.actor` is there when someone else acts as the user: `{ id }`, the user id of a person with the role `impersonate`. The session has the user's claims and so their rights in your app. Refuse what only the user themselves may do (a payment, an export of their data), and write the actor to your own audit log:

```ts
if (user.actor) return new Response('Not while impersonating', { status: 403 });
```

In the token it is the claim `act: { "sub": "usr_…" }` ([RFC 8693, section 4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1)). See [Impersonation](#impersonation).

A session token is valid for `SESSION_TTL`. When `verifySession` finds none, answer 401: the web library then renews the session, and the app sends the request again (see [Sessions](#sessions)).

Other languages can verify the JWT with any JOSE library:
- algorithm `ES256`
- issuer `MADAUTH_ISSUER`
- header `typ` `madauth-session+jwt`
- keys from `/.well-known/jwks.json`

The claims are `sub` (the user's id), `email`, `name`, `picture`, `amr` (how the session was authenticated: `pwd`, `google`, `github`, `email`, `passkey`, `otp`, `sms`), `auth_time` (when the user signed in, kept across renewals), `sid` (the session's id) and `claims` (what admins attached, see [Claims](#claims)).

## Verifying an API key in your backend

A program that calls your API in a user's name sends one of the user's [API keys](api-keys.md) (`Authorization: Bearer madauth_…`). `createApiKeyVerifier` asks the madAuth server whom it acts for and which of its scopes count now, and reuses the answer for a minute:

```ts
import { createApiKeyVerifier } from '@madauth/server/verify';

const verifyApiKey = createApiKeyVerifier({ issuer: 'https://auth.example.com' });

const caller = await verifyApiKey(request); // { user, apiKey: { id, name, scopes } } or null
if (!caller?.apiKey.scopes.includes('orders:read')) return new Response('Forbidden', { status: 403 });
```

Your app lists the scopes of its API at `API_KEY_SCOPES_URL`; see [API keys](api-keys.md#your-apps-scopes).

## OpenID Connect provider

Other applications can sign their users in with madAuth as their OpenID Connect provider, as they would with Keycloak, Auth0 or Cognito: Grafana, Nextcloud, an internal tool, a native or command-line app. Chat apps such as Claude and ChatGPT connect to your app's MCP server through it as well, without being registered: see [Chat apps and other third-party clients](#chat-apps-and-other-third-party-clients). The user signs in on your app's login page with madAuth's dialog and every method that is on; the application gets an ID token, an access token and, with `offline_access`, a refresh token. A device without a browser (a TV, a command-line tool) signs in with a code the user approves, see [Devices without a browser](#devices-without-a-browser). madAuth's own session and the web library don't change: OpenID Connect is for the other applications.

**Register an application** with the admin API: `Madauth.admin.addClient({ name, redirectUris, postLogoutRedirectUris?, public? })` (`POST /auth/admin/clients/add`). The answer has its `client.id`, the client ID, and for a confidential application (one with a server) its `clientSecret`, which only this answer shows: madAuth keeps its SHA-256. A public application (`public: true`: a native, command-line or browser app) has no secret and proves itself with PKCE alone. `listClients()`, `updateClient(id, { name, redirectUris, postLogoutRedirectUris, deviceFlow, tokenExchange, idTokenAlg, newSecret })` and `removeClient(id)` do the rest; `newSecret: true` replaces the secret at once, `deviceFlow: true` lets the application sign in from a [device without a browser](#devices-without-a-browser), `tokenExchange: true` lets a [native app](#native-apps) exchange a Google ID token for tokens, and `idTokenAlg: 'RS256'` signs its ID tokens with RS256 for an application that can't verify ES256 (see [RS256 ID tokens](#rs256-id-tokens)). Changes take an admin's session with a sign-in within the last two minutes, not an API key; listing also works with an API key with the scope `madauth:clients:read`.

**Redirect URIs** match exactly, as registered. They are https, an app's own scheme (`vscode://my.extension/callback`, `com.example.app:/callback`), or http on the user's computer: `http://127.0.0.1`, `http://[::1]` and `http://localhost` match with any port (RFC 8252), since a native app listens on whichever port is free. A fragment (`#`), plain http elsewhere and schemes such as `javascript:` are refused (`invalid_client`).

**Give the application the issuer**, `MADAUTH_ISSUER`. Its discovery document, `<issuer>/.well-known/openid-configuration`, names everything else:

| Endpoint | |
| --- | --- |
| `<issuer>/auth/oidc/authorize` | The authorization request (GET or POST) |
| `<issuer>/auth/oidc/token` | Tokens for a code, a refresh token or a device code |
| `<issuer>/auth/oidc/device` | A device's codes (the device authorization grant) |
| `<issuer>/auth/oidc/nonce` | A native app's nonce for Google's sign-in (the token exchange) |
| `<issuer>/auth/oidc/userinfo` | The user's claims for an access token (GET or POST) |
| `<issuer>/auth/oidc/logout` | Signing the user out (RP-initiated logout) |
| `<issuer>/.well-known/jwks.json` | The keys of the tokens, the same as the sessions' |

The same document is served as the OAuth server metadata (RFC 8414) at `<issuer>/.well-known/oauth-authorization-server`, for clients that look there. Both are cached for five minutes.

Your app's origin passes these on to the madAuth server like the rest of `/auth` and `/.well-known`.

**The flow** is the authorization code flow with PKCE (`S256`), required for every application, also those with a secret. A confidential application authenticates at the token endpoint with `client_secret_basic` or `client_secret_post`. madAuth supports `response_type=code` and `response_mode=query`, the scopes `openid` (required), `profile`, `email` and `offline_access` (a refresh token), `nonce`, `state`, `prompt` (`none`, `login`) and `max_age`; it answers with `iss` (RFC 9207). Registered applications are first-party: an admin registered them, so there is no consent screen, and their access tokens are for themselves (a `resource` parameter is not looked at). [Third-party clients](#chat-apps-and-other-third-party-clients) are asked for the user's consent. It doesn't support the implicit and hybrid flows, request objects, dynamic client registration, the client credentials grant, token introspection or revocation endpoints.

**The login page.** madAuth serves no HTML page of its own. When an authorization request finds nobody signed in, madAuth sends the browser to your app's login page with `madauth_return`, the authorization request to go back to: `/?madauth_return=<issuer>/auth/oidc/authorize?…`. The page signs the user in and goes back:

```ts
// Only to madAuth's authorization endpoint, never to another address.
const back = new URLSearchParams(location.search).get('madauth_return');
const returnTo = back && URL.canParse(back) && new URL(back).origin === location.origin && new URL(back).pathname === '/auth/oidc/authorize' ? back : null;
Madauth.onAuthStateChanged((user) => {
  if (!returnTo) return;
  if (user) location.assign(returnTo);
  else void Madauth.showSignInDialog();
});
```

(With the login page on another origin than the issuer, compare with the issuer's origin instead.) The login page is `/` on the issuer's origin until an admin sets another one: `Madauth.admin.setSettings({ loginUrl: '/login' })`, a path on the issuer's origin or a URL on one of `ALLOWED_ORIGINS`; `null` goes back to `/`. A request with `prompt=login`, or with `max_age` older than the user's sign-in, ends the session at the browser first, so the page shows the dialog; the way back asks for neither again. `prompt=none` answers `login_required` instead of showing the page. A request whose `client_id` or `redirect_uri` is unknown gets a page with the error (400), never a redirect.

**The tokens**, signed with ES256 by the [key service](#key-service), the ID tokens of an application with `idTokenAlg: 'RS256'` with its RS256 key (see [RS256 ID tokens](#rs256-id-tokens)):

- **ID token** (`typ: JWT`, valid an hour): `iss`, `sub` (the user's id, as in the session), `aud` (the client ID), `auth_time`, `amr` (as in the session), `nonce`, `at_hash`; with the scope `email`, `email` and `email_verified`; with `profile`, `name`; and `claims`, what admins attached to the user (see [Claims](#claims)), when there are any.
- **Access token**: a JWT (RFC 9068, `typ: at+jwt`), valid 15 minutes, with `sub`, `aud` and `client_id` (the client ID), `scope`, `auth_time`, `jti` and `claims`. An API checks it offline like a session, with the JWKS, the issuer, `typ` `at+jwt` and, as `aud`, the client IDs of the applications it serves. It can't be taken back before it expires; the user info endpoint refuses it once the user's sessions ended.
- **Refresh token**, only with the scope `offline_access`: opaque, valid 30 days after its last use. Each use gives a new one and ends the one used. For a minute the one used may come again, when the answer got lost or two processes of the application refreshed at once: it gets the same new token, as long as that one wasn't used yet. After that, using one twice ends the whole chain, so whoever holds the newer one (the application, or whoever took a token) signs in again (RFC 9700). The server logs each refused refresh, with the client ID, the user's id where it is known and why (`[madauth] Refresh refused for the client …`), never the token. A narrower `scope` at the refresh is allowed, a wider one is not (`invalid_scope`).

**Ending what an application holds:** a password reset or change, [resetting the user's sign-in](#resetting-a-users-sign-in) and deleting the user end every refresh token of the user and stop the user info endpoint answering their access tokens. Removing an application ends its refresh tokens. The application's sign-out, `logout` with `id_token_hint` (an ID token madAuth issued it, also an expired one), ends that application's refresh tokens of the user and the session at the browser when it is the same user's, then redirects to `post_logout_redirect_uri` (with `state`) when it is one of the application's registered `postLogoutRedirectUris`, or to the issuer's `/`. Without a valid `id_token_hint`, madAuth answers 400: it has no page to ask the user.

madAuth is tested with the `openid-client` library and with the OpenID Foundation's conformance suite, run locally on 31 December 2026 (version 5.3.6); it is not certified. The Config OP plan passes with an [RS256 key](#rs256-id-tokens). The Basic OP plan does not pass as it is, since its requests have no PKCE, which madAuth requires; with PKCE added to them, no test fails, and seven give a warning. See [OpenID Connect conformance](conformance.md) for each result.

### Devices without a browser

A smart TV, a console or a command-line tool has no browser to sign in with, or no keyboard to type a password on. The device authorization grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)) lets it sign in through another device: it shows a code, the user opens your app on their phone or computer, types the code, sees which application asks, and approves it. Auth0, Keycloak and Okta offer the same.

**Allow it per application:** `addClient({ …, deviceFlow: true })` or `updateClient(id, { deviceFlow: true })`. Off by default: whoever can start the flow can send the code to a victim (see below). A public application (`public: true`) is the usual case; a confidential one sends its secret.

**On the device:**

1. `POST <issuer>/auth/oidc/device` with `client_id` (and `client_secret`, or HTTP Basic, for a confidential application) and `scope`, e.g. `openid email offline_access`. The answer: `{ device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval }`. The `user_code` is eight letters, `BCDF-GHJK`, without vowels or letters that look alike; it works ten minutes. `verification_uri` is your app's [login page](#openid-connect-provider) and `verification_uri_complete` the same with `?madauth_device=BCDF-GHJK`, for a QR code.
2. The device shows the code and the URL (or the QR code), and polls `POST <issuer>/auth/oidc/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code` and the client's authentication, every `interval` seconds (five). Until the user decided it answers `400 authorization_pending`; polled faster, `slow_down`; after ten minutes, `expired_token` (start again); once the user refused, `access_denied`. Once approved, it answers the tokens like the code flow: the ID token with the scope `openid`, the access token, and a refresh token with `offline_access`. The device code works once.

**On the user's device,** your app's page, with a session: a user who isn't signed in signs in first.

- `Madauth.showDeviceApprovalDialog()` opens madAuth's dialog: the code's form, then the application's name and the code to compare with the device, with "Approve" and "Deny". With `{ code }` from the URL it skips the form. It resolves with `approved` once the user decided.
- On a custom screen, `Madauth.device.lookup(code)` finds what the device asks for (`client.name`, `scope`, `expiresAt`), typed in any case, with or without the dash; from then on only this user can decide it. `approve(code)` and `deny(code)` decide; approving with a session that doesn't know when the user signed in (from before madAuth 0.6) fails with `reauth_required`, and the dialog asks for the sign-in. See [Custom UI](custom-ui.md#a-devices-sign-in-madauthdevice).
- A page that handles the QR code's URL: `const code = new URLSearchParams(location.search).get('madauth_device'); if (code) void Madauth.showDeviceApprovalDialog({ code });`. The demo does this.

**Against guessing and phishing:** a code of eight letters from twenty (34 bits) is guessable with enough tries, so the lookup takes a session, and a user has five tries within ten minutes (`429 too_many_attempts` after them, also for requests sent at once); a right code gives them back. The code binds to the user who looked it up, so nobody else approves a code the user is looking at. The other way round, an attacker can start the flow and send the victim the code or the QR link: the dialog names the application and tells the user to approve only what they started on a device of theirs. That is why an admin allows the grant per application, and the approval shows the application's name as the admin registered it.

The device's tokens carry the approving user's `auth_time` and `amr`. What ends them is what ends the code flow's: a password reset or change, a sign-in reset, deleting the user, removing the application.

### Chat apps and other third-party clients

Claude, ChatGPT and other chat apps let their users add your app's MCP server as a "connector": the chat then calls your server's tools in the user's name. They sign in with madAuth as their OAuth authorization server, without being registered by an admin: each identifies itself with a **client ID metadata document** ([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), the way the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization) recommends), an https URL as its `client_id` under which it publishes its name and redirect URIs, e.g. ChatGPT's `https://chatgpt.com/oauth/client.json`. The user consents on a page of your app. madAuth offers no dynamic client registration. What madAuth does against misuse is in [Third-party client security](third-party-client-security.md).

**Allow them** with the admin API:

```ts
await Madauth.admin.setSettings({
  thirdPartyClients: {
    hosts: ['claude.ai', 'chatgpt.com'],
    resources: ['https://projectmatch.io/mcp'],
    scopes: ['matches:read', 'profile:read', 'applications:write'],
    consentUrl: '/connect',
  },
});
```

- `hosts`: the hosts whose client ID URLs count, exactly these (no subdomains). Any other site can't ask your users for access in your app's name. Claude's hosted apps and Claude Code publish theirs on `claude.ai`, ChatGPT on `chatgpt.com`.
- `resources`: what a client may ask for with `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), your MCP server's URL. The access token carries it as its `aud`, so your MCP server takes only tokens for itself, and an API that checks for its own audience never takes a chat app's token.
- `scopes`: what a client may get besides `openid` and `offline_access` (a refresh token, so the chat stays connected): your app's scopes from [`API_KEY_SCOPES_URL`](api-keys.md#your-apps-scopes), `profile` and `email`. madAuth's own scopes (`madauth:…`) are never given. A scope with a `role` goes only to a user who holds it, as for API keys.
- `consentUrl`: your app's consent page, a path on the issuer's origin or a URL on one of `ALLOWED_ORIGINS`, like the [login page](#openid-connect-provider).

`null` turns them off. Once they are allowed, the discovery document says `client_id_metadata_document_supported: true` and lists the scopes in `scopes_supported`; it says `token_endpoint_auth_methods_supported` with `none`, `code_challenge_methods_supported: ["S256"]` and `authorization_response_iss_parameter_supported: true` anyway. Claude uses a metadata document only when the server announces both it and `none`; ChatGPT uses its stable `client_id` and redirect URI only with the `iss` parameter (RFC 9207).

**Your MCP server** answers a call without a valid token with `401` and `WWW-Authenticate: Bearer resource_metadata="https://projectmatch.io/.well-known/oauth-protected-resource/mcp", scope="…"`, and serves that protected resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) itself, naming madAuth's issuer as its authorization server. It checks every access token offline like [any other](#openid-connect-provider): the JWKS, the issuer, `typ` `at+jwt`, `aud` its own URL, the expiry and the `scope`. The demo's MCP server is a working example: [`demo/mcp/server.ts`](../demo/mcp/server.ts), at `https://madauth.com/demo/mcp`. On AWS Lambda, a Function URL or API Gateway passes a `WWW-Authenticate` header on as `x-amzn-remapped-www-authenticate`, and a CloudFront function can't put it back (CloudFront runs none on a `4xx` from the origin). Claude still finds the server: without the header, MCP clients look for the metadata at the well-known URL, so serve it there, at `/.well-known/oauth-protected-resource` followed by the MCP server's path, as madauth.com does.

**The flow:**

1. The chat app sends the browser to `<issuer>/auth/oidc/authorize` with its `client_id` URL, a `redirect_uri` from its document, `resource`, `scope`, PKCE (`S256`) and `state`.
2. madAuth fetches the document (see below) and checks the `redirect_uri` against it; an unknown host, a document that can't be used or a redirect URI it doesn't list get a page with the error (400), never a redirect. A `resource` that isn't allowed answers `invalid_target`, a scope that isn't allowed `invalid_scope`, a scope whose role the user lacks `access_denied`.
3. Nobody signed in: your app's [login page](#openid-connect-provider) first, as for any application; set `loginUrl` when your app doesn't handle `madauth_return` at `/`. A user who consented to this client with these scopes (or more) gets the code at once.
4. Otherwise madAuth keeps the request for ten minutes and sends the browser to your consent page with `?madauth_consent=az_…`. Consenting connects the chat app beyond the session, like making an API key, so it takes a sign-in within the last ten minutes: an older session is ended and the login page signs the user in first, then comes back.
5. `Madauth.showConsentDialog({ id })` does the rest in madAuth's dialog: the chat app's name with its host and what each scope allows, "Allow" and "Cancel", a sign-in first when nobody is signed in or the sign-in is too old to allow, and on to where madAuth answers. On your own screen, the page reads the request with `Madauth.consent.lookup(id)`: `{ client: { id, name, host, logoUri }, redirectUri, scopes: [{ name, description }], expiresAt }`, the name and logo from the document, the descriptions of your app's scopes from your scopes list. Show the name together with the host (`claude.ai`), and what each scope allows. "Allow" calls `Madauth.consent.approve(id)`, "Cancel" `Madauth.consent.deny(id)`; both answer `{ redirectTo }`, where the page sends the browser: the authorization again, which now gives the code, or the chat app with `error=access_denied`. Only the user who was signed in when the request came reads and answers it, once.
6. The chat app exchanges the code at the token endpoint (`application/x-www-form-urlencoded`), as a public client (`token_endpoint_auth_method` `none`, no secret) with the PKCE verifier and `resource`. The access token is the usual JWT (`at+jwt`, 15 minutes) with `aud` the resource and `client_id` the client ID URL; the ID token's `aud` is the client ID URL; the refresh token rotates as for every public client (a used one ends the chain; an ended one answers `invalid_grant`). A `resource` at the token endpoint must be the authorization's (`invalid_target`). At each refresh, scopes the admin no longer allows, your app no longer lists or whose role the user lost drop out. A host taken off `hosts` stops its refreshes (`invalid_client`).

`prompt=consent` asks again although the user consented; `prompt=none` answers `consent_required` instead of showing the page.

```ts
// /connect: the consent page, in madAuth's dialog.
const id = new URLSearchParams(location.search).get('madauth_consent');
if (id) void Madauth.showConsentDialog({ id });
```

```ts
// The same on your own screen (ui: 'custom').
const id = new URLSearchParams(location.search).get('madauth_consent');
const request = id ? await Madauth.consent.lookup(id) : null;
if (request?.isSuccess) showConsent(request); // name, host, scopes, Allow / Cancel
async function answer(allow: boolean) {
  const result = allow ? await Madauth.consent.approve(id!) : await Madauth.consent.deny(id!);
  if (result.isSuccess) location.assign(result.redirectTo);
  else if (result.error.code === 'reauth_required') void Madauth.showSignInDialog(); // then answer again
}
```

**The metadata document** must be served at its `client_id` URL as JSON with status 200, and say that `client_id`. madAuth takes only public clients: a document that names authentication methods must allow `none` (ChatGPT's lists `none` and `private_key_jwt`; madAuth doesn't support `private_key_jwt`, and doesn't check a `client_assertion` a client sends anyway: PKCE and the redirect URI bind its code), and one with a `client_secret`, a shared-secret method or both `jwks` and `jwks_uri` is refused. It needs 1 to 20 `redirect_uris`, which match exactly, except those on this computer (`http://localhost`, `http://127.0.0.1`, `http://[::1]`), which match with any port, as for registered [native apps](#native-apps) (Claude Code's). The client ID URL is https on an allowed host without a port, user name, query or fragment, with a path, and written in its canonical form (no `.` segments, the host in lower case): madAuth compares client IDs as strings. It fetches the document without following redirects, only from a host that resolves to public addresses (never this computer, a private network or another special-use range), at most 10 KB within 5 seconds, and keeps it for its `Cache-Control: max-age`, at least 5 minutes and at most a day (an hour without one). A document that can't be used (a redirect, a 4xx, too large, not JSON, not valid) isn't fetched again for a minute; a transient failure (no answer, a 5xx, a timeout) isn't kept, and a document fetched before stays usable for a day while the host fails, but not once it answers with something unusable.

**Connections.** The consent is kept per user and client, with every scope the user gave it. `Madauth.connections.list()` (`GET /auth/connections`) lists the signed-in user's chat apps, `{ connections: [{ id, clientId, name, host, scopes, createdAt, lastUsedAt }] }` (`lastUsedAt`: when it last got tokens, to the hour), and `Madauth.connections.revoke(id)` (`POST /auth/connections/revoke`) ends one: its consent, its refresh tokens and its unused codes, without a recent sign-in, since it only takes access away. Its last access token works until it expires, at most 15 minutes. A password reset or change, [resetting the user's sign-in](#resetting-a-users-sign-in), ending the user's other sessions and deleting the account end every connection, as they end every application's refresh tokens. A connection is no API key: it doesn't count against the user's 20 keys and isn't in their list.

### Native apps

A Capacitor or other native app can use madAuth like a web app, with the session cookie, as long as its WebView is on the same site as the madAuth server. Capacitor gives it a real origin with `server: { hostname: 'app.example.com', androidScheme: 'https' }` in `capacitor.config`: the app is then `https://app.example.com`, same site as `auth.example.com`, and everything in [Custom UI](custom-ui.md#an-id-token-the-app-obtained-itself) works as in the browser. On the default origins (`capacitor://localhost`, `https://localhost`) it doesn't: WebKit drops the cookies of a cross-site server.

The other way is **tokens instead of cookies**: the app is a registered application of the OpenID Connect provider and exchanges the Google ID token it obtained itself (e.g. with [`capacitor-native-google-one-tap-signin`](https://github.com/inouiw/capacitor-native-google-one-tap-signin)) for madAuth's tokens, with the token exchange of [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), as Keycloak and Auth0 offer it. The app's backend then verifies the access token offline, like any [access token](#openid-connect-provider).

1. **Allow it:** `addClient({ name: 'Phone app', public: true, redirectUris: [...], tokenExchange: true })`. The redirect URIs are for the authorization code flow the app falls back to (step 4).
2. **The nonce:** `Madauth.tokens.nonce({ clientId })` (`POST /auth/oidc/nonce` with `client_id`) answers `{ nonce, googleClientId, expiresIn }`. madAuth keeps the nonce for this application for five minutes, and it works once; the app passes it to Google's sign-in (the plugin's `nonce` option) with `googleClientId`, the server's Google client ID the token must be issued for. On iOS this web client ID also goes into the app's `Info.plist` as `GIDServerClientID` (`GIDClientID` stays the iOS client ID, see [Google's iOS guide](https://developers.google.com/identity/sign-in/ios/start-integrating)): without it Google issues the token for the iOS client ID, and the exchange fails with `invalid_grant`, as it does for a token without the nonce: Google's iOS library sets one since GoogleSignIn-iOS 9.0.0. No cookie. A confidential application sends its secret too (`clientSecret`, or HTTP Basic); a native app is a public one.
3. **The exchange:** `Madauth.tokens.exchange({ clientId, credential })` sends the Google ID token to `POST /auth/oidc/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token` and `subject_token_type=urn:ietf:params:oauth:token-type:id_token`. The server checks the token as `google/verify` does (Google's signature, the audience, a verified address) and that its nonce is one this application got just now, finds or creates the user (the sign-up check, `user.signed_up`, `user.signed_in`), and answers the tokens as the device grant does, with `amr: ['google']`: `{ accessToken, idToken, refreshToken, expiresIn, scope }`. The default scope is `openid email profile offline_access`; the app keeps the refresh token in the Keychain or Keystore and renews with `Madauth.tokens.refresh({ clientId, refreshToken })`.
4. **A second step:** when the [policy](#sign-in-methods) asks for a second factor, or the user has to set one up, the exchange answers `400 interaction_required` (with `next` and `factors`) and signs nobody in; the app finishes through the authorization code flow in the system browser (AppAuth and the like), on your app's login page with madAuth's dialog. A user who signs in another way is refused with `invalid_grant`, as with `google/verify`'s `other_method`.

```ts
import { GoogleOneTapAuth } from 'capacitor-native-google-one-tap-signin';

const start = await Madauth.tokens.nonce({ clientId });
if (!start.isSuccess) return showError(start.error);
await GoogleOneTapAuth.initialize({ clientId: start.googleClientId, nonce: start.nonce });
const signIn = await GoogleOneTapAuth.tryAutoOrOneTapSignIn();
if (!signIn.isSuccess) return;
const tokens = await Madauth.tokens.exchange({ clientId, credential: signIn.success!.idToken });
if (!tokens.isSuccess) return tokens.error.code === 'interaction_required' ? openSystemBrowserSignIn() : showError(tokens.error);
await SecureStorage.set('refreshToken', tokens.refreshToken!);
```

What ends the tokens is what ends the code flow's.

**Sign in with Apple** works the same way: the nonce from `Madauth.tokens.nonce` (its answer says `apple: true` when Apple sign-in is on, and has `googleClientId` only when Google's is) goes to Apple's request as it is, and the identity token Apple's sheet answers goes to `exchange` as the `credential`, told apart from Google's by its issuer. Pass `name` (Apple's `fullName`, which comes at the first sign-in only) and `authorizationCode` along, so the server can keep the refresh token that gives the authorization back when the user is deleted; the token's audience, the app's App ID, must be among the provider's `bundleIds` (see [Apple setup](#apple-setup)). The tokens then say `amr: ['apple']`.

## HTTP API

| Method & path | Description |
| --- | --- |
| `GET /auth/config` | Public settings for the web library: `{ google: { clientId, codeFlow, secondFactor } \| null, github: { secondFactor } \| null, password: { minLength, minScore, secondFactor } \| null, authenticator: { signIn, signUp } \| null, email: { verification, change, signInHint? }, emailLink: { secondFactor } \| null, sms, passkey: { signIn, signUp, secondFactor } \| null, providers: [{ id, kind, name, secondFactor }], sso? }` (`sso`: `true` when an [enterprise connection](#enterprise-connections) is on, which `providers` leaves out; `email.change`: whether users can [change their address](sign-in-methods.md#changing-the-address); `email.signInHint`: there when the server sends [sign-in hints](sign-in-methods.md#the-sign-in-hint), `all` when an address without an account gets an e-mail too, else `accounts`; `sms`: whether SMS codes are on as a second factor; `signIn`: whether the app or passkeys sign in on their own; `signUp`: whether people can sign up with them alone; `providers`: the [providers](#providers) that are on). A method is `null` when it is not configured or [switched off](#sign-in-methods). |
| `POST /auth/providers/google/nonce` | Starts a sign-in with an ID token (FedCM / One Tap, or one the app obtains itself: `Madauth.google.nonce()`): returns `{ nonce }` and sets a 5-minute nonce cookie |
| `POST /auth/providers/google/verify` | `{ credential, locale? }` (a Google ID token with that nonce; `Madauth.google.signIn`) → `{ user }` and the session cookie, or the [second step](#the-second-step); 403 `signup_rejected` (a first sign-in the sign-up check refused), 403 `other_method` (the address signs in another way; `methods` says how), 503 `temporarily_unavailable` |
| `POST /auth/providers/google/link` | `{ credential }` (an ID token, with the nonce cookie; `Madauth.google.signIn` with `purpose: 'link'`), signed in within two minutes → `{}`: adds the Google account to the user's [methods](sign-in-methods.md); 401 `reauth_required` or `no_session`, 409 `account_taken` (it signs in another user) |
| `GET /auth/providers/google/start?return_to=` | Starts the redirect flow (needs the Google provider's client secret); with `&link=1`, for a user signed in within two minutes, it adds the Google account to their methods instead |
| `GET /auth/providers/google/callback` | Google redirects here; redirects back to `return_to`, to `return_to#madauth_error=<code>`, or to `return_to#madauth_next=passkey` / `authenticator` / `sms` / `second-factor-setup` (`passkey-setup` for the passkey of a sign-up with one, which no redirect flow reaches today) for the second step, with `&madauth_factors=passkey,authenticator,sms` naming the factors that can finish it (or be set up); `&madauth_method=google` names the method in both cases. After `link=1`: `return_to#madauth_linked=google`, or the error (`account_taken`, `reauth_required`, `no_session`) |
| `GET /auth/providers/github/start?return_to=` | Starts GitHub's redirect flow; `&link=1` adds GitHub to the signed-in user's methods, like Google's |
| `GET /auth/providers/github/callback` | GitHub redirects here; redirects back like Google's callback, with `&madauth_method=github`; `email_unverified` when the GitHub account has no verified e-mail address |
| `GET /auth/providers/<id>/start?return_to=` | Starts [Microsoft's](#microsoft-setup), [Apple's](#apple-setup) or an [OpenID Connect provider's](#openid-connect-provider-setup) redirect flow; `&link=1` adds it to the signed-in user's methods, like Google's. 404 for an id that is none of them |
| `GET /auth/providers/<id>/start` without `return_to` | An [enterprise connection's](#enterprise-connections) start link: `iss`, `login_hint` and `target_link_uri` are optional; 400 for an `iss` that isn't the connection's issuer, and for any other provider |
| `POST /auth/sso/find` | `{ email }` → `{ connection: { id, name } }`, the enterprise connection that has the address's domain and is on, or `{ connection: null }`; also sets the cookie `madauth_login_hint` (5 minutes, used once) for its start route. 400 `invalid_email` |
| `GET /auth/providers/<id>/callback` | The provider redirects here; redirects back like Google's callback, with `&madauth_method=<id>`; for an address the provider doesn't vouch for, `#madauth_next=email-confirmation&madauth_email=<masked>` and the confirmation e-mail (see [OpenID Connect provider setup](#openid-connect-provider-setup)); for an account without an address, `#madauth_next=email-address` and the `madauth_pending_account` cookie; `email_unverified` when the server sends no e-mails for either; `temporarily_unavailable` when its discovery document can't be read |
| `POST /auth/providers/apple/callback` | Apple's answer (`form_post`: `code`, `state`, `user` the first time) → 303 to the GET callback with `code` and `state`, keeping the name in the `madauth_provider_name` cookie; nothing is checked here (see [Apple security](apple-security.md)). 404 for any other provider |
| `POST /auth/providers/apple/nonce` | Starts a native app's sign-in with an identity token (`Madauth.apple.nonce()`): returns `{ nonce }` and sets a 5-minute nonce cookie; 404 without an Apple provider, 403 `method_disabled` |
| `POST /auth/providers/apple/verify` | `{ credential, name?, authorizationCode?, locale? }` (an Apple identity token for one of the provider's App IDs or its Services ID, with that nonce; `name` as Apple's `fullName` `{ firstName, lastName }` or text; `Madauth.apple.signIn`) → `{ user }` and the session cookie, or the [second step](#the-second-step); 401 `verification_failed` (also when Apple refuses `authorizationCode`), 403 `email_unverified`, `signup_rejected`, `other_method`, 503 `temporarily_unavailable` |
| `POST /auth/providers/apple/link` | `{ credential, authorizationCode? }` with the nonce cookie, signed in within two minutes → `{}`: adds the Apple ID to the user's methods (`Madauth.apple.signIn` with `purpose: 'link'`); 401 `reauth_required` or `no_session`, 409 `account_taken` |
| `GET /auth/providers/<id>/address` | With the `madauth_pending_account` cookie → `{ suggestion }`: the address the provider hinted at (`preferred_username`), or null; 400 `challenge_expired` without the cookie (more than ten minutes) |
| `POST /auth/providers/<id>/address` | `{ email, redirectTo, locale? }` with that cookie → 202, the same for every address: the confirmation e-mail to it (the code then goes to `/auth/email/verify` with the address), or `email.send_already_registered` to an address that signs in another way; 400 `invalid_email` or `challenge_expired`, 403 `signup_rejected` or `method_disabled`, 503 `temporarily_unavailable` |
| `POST /auth/password/signin` | `{ email, password }` → `{ user }` and the session cookie, or the second step; 401 `invalid_credentials`, 403 `email_unverified`, 429 `too_many_attempts` |
| `POST /auth/password/signup` | `{ email, password, name?, redirectTo, locale? }` → 202, and the confirmation e-mail; 400 `invalid_email` or `weak_password`, 403 `signup_rejected`, 503 `temporarily_unavailable` |
| `POST /auth/password/add` | `{ password }`, signed in within two minutes → `{}`: adds a password to the user's methods; 400 `weak_password`, 401 `reauth_required` or `no_session`, 409 `already_added` |
| `POST /auth/password/change` | `{ current, password }`, signed in (no recent sign-in needed: `current` proves it) → `{}` and new session cookies for the same sign-in: changes the user's password, ends their other sessions and deletes their unused e-mail links and codes; a wrong `current` counts toward the [lockout](password-security.md#brute-force) like a sign-in. 400 `weak_password` (checked first, so it is not counted), 401 `invalid_credentials` or `no_session`, 404 `method_not_found` (no password), 429 `too_many_attempts` |
| `POST /auth/password/send-reset` | `{ email, redirectTo, locale? }` → 202, and the reset e-mail if the address has a password (`email.send_password_reset_no_password` if its user has none); 503 `temporarily_unavailable` |
| `POST /auth/password/reset` | `{ password, token }` or `{ password, email, code }` → `{ user }` and the session cookie, or the second step; ends all older sessions; 400 `weak_password`, `link_invalid` or `code_invalid`, 429 `codes_locked` |
| `POST /auth/email/send-verification` | `{ email, redirectTo, locale? }` → 202, and the confirmation e-mail again, for a sign-up with a password, the authenticator app or a passkey; without `email`, for the sign-up through a provider that the `madauth_confirmation` cookie names; 503 `temporarily_unavailable` |
| `POST /auth/email/verify` | `{ token }`, `{ email, code }`, or `{ code }` with the `madauth_confirmation` cookie (a sign-up through a provider) → `{ user }` and the session cookie, or the second step (a sign-up with the app: `authenticator_setup_required` with `factors: ["authenticator"]`; with a passkey: `passkey_setup_required` with `factors: ["passkey"]`); 400 `link_invalid` or `code_invalid`, 429 `codes_locked` |
| `POST /auth/email/sign-in-hint` | `{ email, redirectTo, locale? }` → 202, the same for every address: `email.send_sign_in_hint` to the owner of an address that signs in, `email.send_no_account` to one nobody signs in with (see [The sign-in hint](sign-in-methods.md#the-sign-in-hint)); 400 `invalid_email`, 503 `temporarily_unavailable`. There only when the webhook sends `email.send_sign_in_hint`. |
| `POST /auth/email/change` | `{ email, redirectTo, locale? }`, signed in within two minutes → 202, the same for every address: the link and code to the new address (`email.send_email_change`), or `email.send_already_registered` to the owner of an address another account has. 400 `invalid_email` or `same_email`, 401 `no_session` or `reauth_required`, 429 `too_soon` (an e-mail went to the user less than a minute ago), 503 `temporarily_unavailable`; 404 when `WEBHOOK_EVENTS` lacks `email.send_email_change`. See [Changing the address](sign-in-methods.md#changing-the-address). |
| `POST /auth/email/change/confirm` | `{ token, redirectTo, locale? }` (any browser) or `{ code, redirectTo, locale? }` (signed in) → `{ email }`, and new session cookies at a browser that is signed in: the address is the new one, confirmed; the former address gets `email.send_email_changed`. 400 `link_invalid` or `code_invalid`, 401 `no_session` (a code without a session), 409 `email_taken` (another account proved the address meanwhile), 429 `codes_locked` |
| `POST /auth/email-link/send` | `{ email, redirectTo, locale? }` → 202, and the sign-in e-mail (`email.send_signin_link`) with a link and a code; a new address is signed up first (`user.signing_up`), the owner of an address that signs in another way gets `email.send_already_registered` instead; 400 `invalid_email`, 403 `signup_rejected`, 503 `temporarily_unavailable` |
| `POST /auth/email-link/add` | `{}`, signed in within two minutes → `{}`: adds the e-mail link to the user's methods; 401 `reauth_required` or `no_session`, 409 `already_added` |
| `POST /auth/email-link/verify` | `{ token }` or `{ email, code }` → `{ user }` and the session cookie (`amr: ["email"]`), or the second step; 400 `link_invalid` or `code_invalid`, 429 `codes_locked` |
| `POST /auth/authenticator/setup` | `{}`, signed in within two minutes or in the second step → `{ secret, uri }` (base32, and the `otpauth://` URI for the QR code) and a 10-minute setup cookie; a user who has an app sends `{ code }` or `{ recoveryCode }` from it, since the new one replaces it (401 `code_required`, `code_invalid`); the approval holds for ten minutes in the setup cookie, so a setup started again needs no second code; 401 `reauth_required` or `no_session` |
| `POST /auth/authenticator/confirm` | `{ code }` → `{ recoveryCodes }`, or `{ user, recoveryCodes }` and the session cookie when the setup finished a sign-in; 400 `setup_expired` (also when the app was set up or removed elsewhere since the setup started) or `code_invalid`, 401 `no_session` |
| `POST /auth/authenticator/verify` | `{ code }` or `{ recoveryCode }`, with the challenge cookie → `{ user }` and the session cookie; 401 `challenge_expired` or `code_invalid`, 429 `too_many_attempts` |
| `POST /auth/authenticator/signin` | `{ email, code }` or `{ email, recoveryCode }` → `{ user }` and the session cookie, when the app is allowed as a sign-in method; 401 `invalid_credentials`, 429 `too_many_attempts` |
| `POST /auth/authenticator/signup` | `{ email, name?, redirectTo, locale? }` → 202, and the confirmation e-mail; the setup follows the confirmation; 400 `invalid_email`, 403 `signup_rejected`, 503 `temporarily_unavailable` |
| `POST /auth/authenticator/remove` | `{ code }` or `{ recoveryCode }`, signed in within two minutes → `{}`; 401 `code_invalid` or `reauth_required`, 403 `required_by_policy` (a required policy, and no other second factor) or `only_method` (the app is the user's last way to sign in) |
| `POST /auth/authenticator/recovery-codes` | `{ code }` or `{ recoveryCode }`, signed in within two minutes → `{ recoveryCodes }` (the old ones stop working); 400 `no_authenticator`, 401 `code_invalid` or `reauth_required` |
| `GET /auth/authenticator/status` | `{ enabled, recoveryCodesLeft }` for the signed-in user; 401 `no_session` |
| `POST /auth/sms/setup` | `{ phone, locale?, code? }`, signed in (a first number within two minutes, else 401 `reauth_required`) or in the setup step of a sign-in → 202 `{ phone }` (masked), the SMS (`sms.send_code`, `purpose: "setup"`) and a 10-minute setup cookie; a user who has a number sends `{ code }` from an SMS to the current one (401 `code_required`, `code_invalid`); 400 `invalid_phone`, 401 `no_session`, 429 `too_soon`, 503 `temporarily_unavailable` |
| `POST /auth/sms/confirm` | `{ code }` → `{}`, or `{ user }` and the session cookie when the setup finished a sign-in; 400 `setup_expired`, 401 `code_invalid`, 429 `too_many_attempts` |
| `POST /auth/sms/send` | `{ locale? }`, with the challenge cookie (the second step) or signed in within two minutes (to approve a change, which this starts) → 202 `{ phone }` and the SMS; 400 `no_phone`, 401 `challenge_expired`, `reauth_required` or `no_session`, 429 `too_soon`, 503 `temporarily_unavailable` |
| `POST /auth/sms/verify` | `{ code }`, with the challenge cookie → `{ user }` and the session cookie; 401 `challenge_expired` or `code_invalid`, 429 `too_many_attempts` |
| `POST /auth/sms/remove` | `{ code }` (from an SMS sent with `send`), signed in → `{}`; 400 `no_phone`, 401 `code_invalid`, 403 `required_by_policy` (a required policy, and no other second factor) |
| `GET /auth/sms/status` | `{ enabled, phone }` (masked, or null) for the signed-in user; 401 `no_session` |
| `POST /auth/passkey/signup` | `{ email, name?, redirectTo, locale? }` → 202, and the confirmation e-mail; the passkey is created after the confirmation; 400 `invalid_email`, 403 `signup_rejected`, `method_disabled` (passkeys don't sign in on their own) or `forbidden_origin` (the app, or the page of `redirectTo`, is outside `PASSKEY_RP_ID`), 503 `temporarily_unavailable`. See [Passkeys](#passkeys). |
| `POST /auth/passkey/register/options` | `{}`, signed in within two minutes, in the setup step of a sign-in, or in a sign-up with a passkey → the options for `navigator.credentials.create()` (JSON) and a 5-minute ceremony cookie; 401 `reauth_required` or `no_session`, 403 `forbidden_origin` (the app is outside `PASSKEY_RP_ID`) |
| `POST /auth/passkey/register/verify` | `{ response, name? }` (the browser's answer, as `PublicKeyCredential.toJSON()` gives it) → `{ passkey: { id, name, createdAt, lastUsedAt } }`, or `{ passkey, user }` and the session cookie when it finished a sign-in or a sign-up (the step of `passkey_setup_required`; in a sign-up whose `passkey` policy asks for a second factor, it answers `second_factor_setup_required` with the factors to set up next); 400 `setup_expired` (also when a sign-up got another method meanwhile), 401 `verification_failed`, 409 `already_added`. See [Passkeys](#passkeys). |
| `POST /auth/passkey/signin/options` | `{}` → the options for `navigator.credentials.get()` (no list of passkeys: the browser offers the user's own) and the ceremony cookie, when passkeys are allowed as a sign-in method |
| `POST /auth/passkey/signin/verify` | `{ response }` → `{ user }` and the session cookie (`amr: ["passkey"]`), or the second step; 400 `setup_expired`, 401 `passkey_unknown` (the server doesn't know the passkey) or `verification_failed` |
| `POST /auth/passkey/verify/options` | `{}`, with the challenge cookie → the options for `navigator.credentials.get()` with the user's passkeys; 401 `challenge_expired` |
| `POST /auth/passkey/verify` | `{ response }`, with the challenge and the ceremony cookie → `{ user }` and the session cookie; 401 `challenge_expired` or `verification_failed` |
| `POST /auth/passkey/rename` | `{ id, name }`, signed in → `{ passkey }`; 400 `invalid_options`, 404 `method_not_found` |
| `GET /auth/methods` | `{ methods: [{ id, method, signIn, removable, createdAt, email?, name?, lastUsedAt? }], secondFactors, preferredSecondFactor }`: the signed-in user's [sign-in methods](sign-in-methods.md), the authenticator app among them (`signIn`: whether it signs in on its own now; `removable`: whether `/auth/methods/remove` takes it), and their second factors that are on, in the order a sign-in asks for them, with the preferred one (null for the usual order); 401 `no_session` |
| `POST /auth/second-factor/preferred` | `{ factor }`, signed in (no recent sign-in needed) → `{}`: the second factor (`passkey`, `authenticator`, `sms`) a sign-in asks for first, or `null` for the usual order; 400 `invalid_options`, 401 `no_session`, 404 `method_not_found` (the user has no such factor, or it is off) |
| `POST /auth/methods/remove` | `{ id }`, signed in within two minutes → `{}`: removes a password, Google, GitHub (its authorization at GitHub too), an OpenID Connect provider, the e-mail link or a passkey; 400 `invalid_options` (the app: `/auth/authenticator/remove`), 401 `reauth_required`, 403 `only_method` or `required_by_policy`, 404 `method_not_found` |
| `GET /auth/api-keys/scopes` | `{ scopes: [{ name, description, role, endpoints, allowed }] }`: every scope an [API key](api-keys.md) can have, madAuth's and your app's (`role`: the role a user needs for it, or null; `allowed`: whether the signed-in user may give a key it). Public. |
| `GET /auth/api-keys` | `{ apiKeys: [{ id, name, scopes, createdAt, expiresAt, lastUsedAt }] }`: the signed-in user's keys; 401 `no_session` |
| `POST /auth/api-keys/create` | `{ name, scopes, expiresAt? }`, signed in within two minutes → `{ key, apiKey }` (the key, shown this once); 400 `invalid_options` or `invalid_scopes`, 401 `reauth_required` or `no_session`, 403 `scope_not_allowed` (a scope whose role the user doesn't hold), 409 `too_many_api_keys`, 503 `temporarily_unavailable` (your app's scopes can't be read) |
| `POST /auth/api-keys/revoke` | `{ id }`, signed in → `{}`; 404 `api_key_not_found` |
| `POST /auth/api-keys/verify` | With `Authorization: Bearer madauth_…`, for your backend → `{ user, apiKey: { id, name, scopes } }` (the scopes that count now); 401 `invalid_api_key` |
| `GET /auth/session` | `{ user }` for the current session, [renewing](#sessions) it if needed; 401 `no_session`, which also clears the cookies |
| `POST /auth/logout` | Clears the cookies of the session and ends it: its record goes, `user.session_ended` with `reason: signed_out` |
| `GET /auth/sessions` | `{ sessions: [{ id, current, browser, os, ip, signedInAt, amr, createdAt, lastActiveAt, expiresAt }] }`: the signed-in user's [sessions](#seeing-and-ending-sessions), the current one first; 401 `no_session` |
| `POST /auth/sessions/end` | `{ id }`, signed in within two minutes → 204; the session stops at its next renewal (the current one at once: its cookies are cleared); 401 `reauth_required` or `no_session`, 404 `session_not_found` |
| `POST /auth/sessions/end-others` | Signed in within two minutes → `{ ended }` (how many) and new cookies for this session: the session version goes up, which also ends sessions without a record, pending second steps and OpenID Connect refresh tokens; 401 `reauth_required` or `no_session` |
| `POST /auth/impersonation/start` | `{ userId }` or `{ email }`, `reason?`, `locale?`, with the role `impersonate` and signed in within two minutes → `{ user, notified }` and the cookies of the [impersonation](#impersonation); 400 `invalid_email` or `invalid_options`, 401 `reauth_required` or `no_session`, 403 `forbidden`, `user_not_impersonable` or `not_while_impersonating`, 404 `user_not_found`, 503 `temporarily_unavailable` (the e-mail could not be sent) |
| `POST /auth/impersonation/end` | Ends the impersonation at this browser, if there is one → `{ user }`, whoever's own session goes on, and its cookies; 401 `no_session` |
| `POST /auth/admin/users/search` | `{ role?, email?, signedUpAfter?, signedUpBefore?, pending?, limit?, cursor? }` → `{ users: [{ id, email, name, emailVerified, claims, methods, signedUpAt, pending }], cursor? }`, for admins; 400 `invalid_search`, `invalid_email`. See [Searching users](#searching-users). |
| `POST /auth/admin/claims/get` | `{ email }` → `{ email, userId, claims }`, for users with the role `admin`; 401 `no_session`, 403 `forbidden`, 400 `invalid_email`, 404 `user_not_found`. See [Claims](#claims). |
| `POST /auth/admin/claims/set` | `{ email, claims }` → `{ email, userId, claims }`: replaces the claims of the user (a session within two minutes of its sign-in, else 401 `reauth_required`; an API key with the scope needs none, as for every admin change but the providers'); also 400 `invalid_claims`, 403 `own_admin_role` (it would take the role `admin` from the caller, see [The first admin](#the-first-admin)) |
| `POST /auth/admin/settings/get` | `{}` → `{ methods: { google: { configured, enabled, allowAsSignInMethod, secondFactor }, github: { … }, password: { … }, authenticator: { … }, 'email-link': { … }, passkey: { … }, sms: { … } }, password: { minLength, minScore }, loginUrl, thirdPartyClients }` (`loginUrl`: the [login page](#openid-connect-provider) an admin set, or `null`; `thirdPartyClients`: what [chat apps](#chat-apps-and-other-third-party-clients) may do, or `null`), for admins. See [Sign-in methods](#sign-in-methods) and [Password rules](#password-rules). |
| `POST /auth/admin/settings/set` | `{ methods?: { <id>: { allowAsSignInMethod, secondFactor } }, password?: { minLength?, minScore? }, loginUrl?: string \| null, thirdPartyClients?: { hosts, resources, scopes, consentUrl } \| null }`, any of them (`methods` is the list of the methods that are on, each with both settings; what `password` leaves out takes its default) → the same; 400 `invalid_settings` when a setting doesn't fit its method, `thirdPartyClients` isn't [as described](#chat-apps-and-other-third-party-clients) (503 `temporarily_unavailable` while your app's scopes can't be read), a policy has no second factor that is on, or no method that creates users would stay on, and then nothing is changed; with a session, 401 `reauth_required` more than two minutes after its sign-in |
| `POST /auth/admin/settings/method` | `{ method, setting }`, `setting` as in `settings/set` or `null` (off) → like `settings/set`: changes only that method's entry in the stored list, so what another admin changes meanwhile stays; checked like `settings/set` (400 `invalid_settings`) |
| `POST /auth/admin/providers/list` | `{}` → `{ providers: [{ id, kind, name, clientId, hasClientSecret, callbackUrl, createdAt, updatedAt }], callbackBase }` (plus `issuer`, `scopes`, `trustEmail` and `preset` for `oidc`, `tenant` for `microsoft`, `teamId`, `keyId` and `bundleIds` for `apple`; `callbackBase`: `<MADAUTH_ISSUER>/auth/providers/`, a new provider's callback URL is `<callbackBase><id>/callback`), for admins (an API key needs `madauth:providers:read`), or with the [setup token](#first-setup). See [Providers](#providers). |
| `POST /auth/admin/providers/add` | `{ kind, name?, clientId, clientSecret? }`, for `oidc` also `{ id, name, issuer, scopes?, trustEmail? }` or `{ preset, id?, name?, issuer?, scopes?, trustEmail? }` (`issuer` for `gitlab` only), for `facebook` and `x` nothing more, for `microsoft` `{ tenant }`, for `apple` `{ teamId, keyId, bundleIds? }` (its `clientSecret` is the `.p8` key) → `{ provider }`: adds a provider, off until switched on (an OpenID Connect provider only when its discovery document can be read, Apple only with an EC P-256 key); an admin's session with a sign-in within ten minutes (401 `reauth_required`; an API key gets 403 `forbidden`), or the setup token; 400 `invalid_provider`, 409 `provider_exists`, 401 `invalid_setup_token` |
| `POST /auth/admin/providers/update` | `{ id, name?, clientId?, clientSecret?, scopes?, trustEmail?, tenant?, teamId?, keyId?, bundleIds? }` (`clientSecret: null` removes Google's; `scopes` and `trustEmail` for `oidc`, `tenant` for `microsoft`, the rest for `apple`) → `{ provider }`; like `add`, and 404 `provider_not_found` |
| `POST /auth/admin/providers/remove` | `{ id }` → `{ provider, usersWithoutSignIn }`: removes a provider, its users' accounts stay; like `update`. With `dryRun: true` → `{ provider, usersWithoutSignIn, dryRun: true }`: only counts, like `list` (no recent sign-in needed); 400 `invalid_options` for a `dryRun` that is no boolean |
| `POST /auth/admin/sign-in/reset` | `{ email, newEmail? }` → `{ email, userId }` (a session within two minutes of its sign-in, else 401 `reauth_required`): removes all of the user's sign-in methods and second factors, ends their sessions and marks the address unconfirmed, for admins; they sign up again. With `newEmail` the user gets that address first (409 `email_taken` if another account has it). See [Resetting a user's sign-in](#resetting-a-users-sign-in). |
| `POST /auth/admin/users/delete` | `{ email }` → `{ email, userId }` (a session within two minutes of its sign-in, else 401 `reauth_required`; an API key with the scope `madauth:users:delete` needs none): deletes the user with all their sign-in methods, claims, API keys and pending links, for admins; the address can sign up again as a new user. 400 `invalid_email`, 404 `user_not_found`, 403 `forbidden` (the user has the role `admin`), `own_admin_role` (the caller). See [Deleting a user](#deleting-a-user). |
| `POST /auth/admin/sessions/list` | `{ userId }` → `{ email, userId, sessions }`: the user's [sessions](#ending-a-users-sessions) (`current` marks the admin's own); 404 `user_not_found`. API keys need `madauth:sessions:read`. |
| `POST /auth/admin/sessions/end` | `{ userId, id }`, `id` a session's or `"all"` (which also raises the session version) → `{ email, userId, ended }`; needs a recent sign-in (API keys: `madauth:sessions:end`); 400 `invalid_options`, 404 `user_not_found` or `session_not_found` |
| `POST /auth/admin/api-keys/list` | `{ email }` → `{ email, userId, apiKeys }`: the user's [API keys](api-keys.md), for admins with a session (an API key gets 403 `forbidden`) |
| `POST /auth/admin/api-keys/revoke` | `{ email, id }` → `{ email, userId }`; 404 `api_key_not_found` |
| `POST /auth/account/delete` | Deletes the account of the user signed in within two minutes (else 401 `reauth_required`) and clears the session cookie; `200 { googleSub }` if they had a Google account, otherwise `204`; with an authenticator app `{ code }` or `{ recoveryCode }` is needed (401 `code_required`, `code_invalid`); 401 `no_session`, 403 `own_admin_role` (the user has the role `admin`). See [Deleting an account](#deleting-an-account). |
| `POST /auth/admin/clients/list` | `{}` → `{ clients: [{ id, name, public, redirectUris, postLogoutRedirectUris, deviceFlow, tokenExchange, idTokenAlg, createdAt, updatedAt }] }`: the applications that sign in with madAuth, for admins (an API key needs `madauth:clients:read`). See [OpenID Connect provider](#openid-connect-provider). |
| `POST /auth/admin/clients/add` | `{ name, redirectUris, postLogoutRedirectUris?, public?, deviceFlow?, tokenExchange?, idTokenAlg? }` → `{ client, clientSecret? }` (the secret, shown this once; none for a public client): an admin's session with a sign-in within two minutes (401 `reauth_required`; an API key gets 403 `forbidden`); 400 `invalid_client` (also for `idTokenAlg: "RS256"` without an RS256 key, see [RS256 ID tokens](#rs256-id-tokens)) |
| `POST /auth/admin/clients/update` | `{ id, name?, redirectUris?, postLogoutRedirectUris?, deviceFlow?, tokenExchange?, idTokenAlg?, newSecret? }` → `{ client, clientSecret? }` (`newSecret: true`: a new secret, the old one stops working); like `add`, and 404 `client_not_found` |
| `POST /auth/admin/clients/remove` | `{ id }` → `{ client }`: removes the application and ends its refresh tokens; like `update` |
| `GET /.well-known/openid-configuration` | The discovery document of madAuth as an [OpenID Connect provider](#openid-connect-provider) |
| `GET`, `POST /auth/oidc/authorize` | The authorization request: redirects to the `redirect_uri` with `code`, `state` and `iss`, or with `error`; to the app's login page with `madauth_return` when nobody is signed in; a page (400) for an unknown `client_id` or `redirect_uri` |
| `POST /auth/oidc/token` | `grant_type=authorization_code` (`code`, `redirect_uri`, `code_verifier`), `refresh_token` (`refresh_token`, `scope?`), `urn:ietf:params:oauth:grant-type:device_code` (`device_code`) or `urn:ietf:params:oauth:grant-type:token-exchange` (`subject_token`, a Google ID token with madAuth's nonce, `subject_token_type=urn:ietf:params:oauth:token-type:id_token`, `scope?`, `locale?`), the client authenticated by HTTP Basic, `client_id` and `client_secret`, or for a public client `client_id` alone → `{ access_token, token_type, expires_in, id_token, refresh_token, scope }` (`id_token` when `scope` has `openid`, `refresh_token` when it has `offline_access`); 400 `invalid_grant`, `invalid_scope`, `unsupported_grant_type`, `invalid_request`, and for a device `authorization_pending`, `slow_down`, `expired_token`, `access_denied`; for an exchange 400 `interaction_required` (with `next` and `factors`), `unauthorized_client`, 503 `temporarily_unavailable`; 401 `invalid_client` |
| `POST /auth/oidc/nonce` | The client's authentication → `{ nonce, google_client_id, expires_in }`: the nonce for Google's sign-in of a [native app](#native-apps); 400 `unauthorized_client` (the application's `tokenExchange` is off) or `invalid_request` (Google sign-in is off), 401 `invalid_client` |
| `POST /auth/oidc/device` | The client's authentication and `scope?` → `{ device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval }` (the [device authorization grant](#devices-without-a-browser)); 400 `unauthorized_client` (the application's `deviceFlow` is off), 401 `invalid_client` |
| `POST /auth/device/lookup` | `{ code }`, signed in → `{ code, client: { id, name }, scope, expiresAt }`: what the device with this user code asks for, bound to this user from now on; 401 `no_session`, 404 `device_code_invalid`, 429 `too_many_attempts` (five wrong codes within ten minutes) |
| `POST /auth/consent/lookup` | `{ id }` (from `madauth_consent`), signed in as the user the request waits for → `{ id, client: { id, name, host, logoUri }, redirectUri, scopes: [{ name, description }], expiresAt }`: what a [chat app](#chat-apps-and-other-third-party-clients) asks for; 401 `no_session`, 404 `consent_not_found` |
| `POST /auth/consent/approve` | `{ id }`, signed in within the last 20 minutes → `{ redirectTo }` (the authorization again, which now issues the code): keeps the consent; 401 `no_session` or `reauth_required`, 404 `consent_not_found` (unknown, expired after ten minutes, another user's, or answered) |
| `POST /auth/consent/deny` | `{ id }`, signed in → `{ redirectTo }` (the chat app with `error=access_denied`, its `state` and `iss`); 401 `no_session`, 404 `consent_not_found` |
| `GET /auth/connections` | `{ connections: [{ id, clientId, name, host, scopes, createdAt, lastUsedAt }] }`: the signed-in user's connected chat apps, oldest first; 401 `no_session` |
| `POST /auth/connections/revoke` | `{ id }`, signed in → `{}`: ends the connection's consent, refresh tokens and unused codes; 401 `no_session`, 404 `connection_not_found` |
| `POST /auth/device/approve`, `deny` | `{ code }`, signed in, after `lookup` → `{}`; 401 `no_session`, 401 `reauth_required` (approving with a session from before 0.6, which has no sign-in time), 404 `device_code_invalid` |
| `GET`, `POST /auth/oidc/userinfo` | With `Authorization: Bearer <access token>` → `{ sub, email?, email_verified?, name?, claims? }`; 401 `invalid_token` |
| `GET`, `POST /auth/oidc/logout` | `id_token_hint`, `post_logout_redirect_uri?`, `state?`, `client_id?`: signs the user out of the application and redirects (see [OpenID Connect provider](#openid-connect-provider)); 400 for a missing or wrong `id_token_hint` or an unregistered `post_logout_redirect_uri` |
| `GET /.well-known/jwks.json` | Public keys to verify sessions and the tokens of the OpenID Connect provider: the ES256 keys, then the RS256 keys if there are any |
| `GET /.well-known/webhook-keys.json` | Public keys (Ed25519) to verify the webhook calls' `v1a` signatures, the one that signs first; empty without a [webhook signing key](#webhook-signing-key). See [Signatures](#signatures) |
| `GET /health` | `ok` |

POST requests must come from an origin in `ALLOWED_ORIGINS`, except those with an `Authorization` header (a program's [API key](api-keys.md)) and those to `/auth/oidc/*`, which other applications call from anywhere (with CORS for any origin, without cookies). The admin routes take an admin's API key with the route's scope instead of a session, except those that manage keys. The e-mail endpoints answer 202 whether or not the address has an account, and at most one e-mail per minute is sent to an account. The routes of Google, of GitHub, of e-mail & password, of the e-mail link and of SMS codes return 404 when the method is not configured; the routes that change a signed-in user's methods need a sign-in within the last two minutes (renewals don't count) and answer `401 reauth_required` otherwise; every method's routes return 403 `method_disabled` when it is not on, except the redirect flows' `start` and `callback`, which send the browser back to `return_to` with `madauth_error=method_disabled`.

### The second step

When the [policy](#sign-in-methods) of a method asks for a second factor, `google/verify`, `password/signin`, `password/reset`, `email/verify`, `email-link/verify` and `passkey/signin/verify` answer `401 { "error": "passkey_required", "method": "password", "factors": ["passkey", "authenticator"] }` (the user has a passkey; `factors` lists what they can finish with, in the order passkey, app, phone), `401 { "error": "authenticator_required", …, "factors": ["authenticator", "sms"] }` (the app first), `401 { "error": "sms_required", …, "factors": ["sms"] }` (a phone only) or `401 { "error": "second_factor_setup_required", …, "factors": ["passkey", "authenticator", "sms"] }` (they set up one of these first) instead of `{ user }` (a sign-up with a passkey alone: `email/verify` answers `401 { "error": "passkey_setup_required", "method": "passkey", "factors": ["passkey"] }`, and `POST /auth/passkey/register/options` and `verify` create its passkey), and set a 10-minute challenge cookie on `/auth`; the session there was at that browser, if any, is cleared, so whoever was signed in is signed out until the step is done. The sign-in then goes on with `POST /auth/passkey/verify/options` and `verify`, `POST /auth/authenticator/verify` or `POST /auth/sms/send` and `verify` (each for a factor in `factors`), or with the setup of a passkey, the app or a phone; if an admin switched the method off meanwhile, they answer `403 method_disabled`. The redirect flows (Google's code flow, GitHub) return with `#madauth_next=passkey`, `authenticator`, `sms`, `second-factor-setup` or `passkey-setup` instead, with `madauth_factors` and `madauth_method`. A sign-up with the app alone answers `authenticator_setup_required` (`factors: ["authenticator"]`) once the address is confirmed: the app is set up next, nothing else (a setup step is named `<method>_setup_required` when one method is being created, `second_factor_setup_required` when the user chooses a second factor). The web library handles the second step by itself, with or without `new Authenticator()` and `new Passkey()`.

# madAuth on Cloudflare Workers

Runs the madAuth server as a Cloudflare Worker on your app's domain, with the users in a [D1](https://developers.cloudflare.com/d1/) database.

- [`src/index.ts`](src/index.ts) is the Worker: one line that exports `@madauth/server/cloudflare`.
- [`wrangler.jsonc`](wrangler.jsonc) has its settings, the database and the routes.

What works on Workers and what doesn't is in [Cloudflare Workers](../../docs/server.md#cloudflare-workers).

## What you need

- A Cloudflare account with the **Workers Paid** plan ($5 a month) for sign-in with a password: hashing one takes about 100 to 200 ms of CPU time, and the Free plan ends a request after 10 ms.
- Your app's domain on Cloudflare (proxied), e.g. `example.com`.
- Node.js 22.19 or newer.
- For the e-mail methods: a [webhook receiver](../../docs/server.md#webhooks) that sends the e-mails.

## 1. Get the template

Copy this folder into your project, or clone the repository, and install the dependencies in it:

```bash
npm install
```

## 2. Configure it

In `wrangler.jsonc`, replace `example.com` with your domain, in `routes`, `MADAUTH_ISSUER` and `ALLOWED_ORIGINS`. Set `INITIAL_ADMIN_EMAIL` to your address, and `WEBHOOK_URL` and `WEBHOOK_EVENTS` if you have a receiver. Every setting is in [Configuration](../../docs/server.md#configuration).

The routes put madAuth under `/auth/*` of your app's own domain, so its cookies are first-party, and send it the four files it serves under `/.well-known/`. The rest of the domain stays as it is, your app's own files under `/.well-known/` (`security.txt`, `apple-app-site-association`, `assetlinks.json`, ACME challenges) among them.

## 3. Make the keys

Write madAuth's keys to `secrets.env`: one signs the sessions, the other (Ed25519) the webhook calls.

```bash
printf "MADAUTH_SIGNING_KEY='{\"keys\":[%s,%s]}'\n" "$(npx @madauth/server generate-key)" "$(npx @madauth/server generate-key --ed25519)" > secrets.env
```

**Keep a copy in your password manager.** Cloudflare doesn't show a secret again, and without the key the stored authenticator apps and recovery codes are of no use.

## 4. Deploy

The first deploy takes the secrets along, creates the D1 database and writes its id into `wrangler.jsonc`:

```bash
npx wrangler deploy --secrets-file secrets.env
```

Then delete `secrets.env`. Later deploys keep the secrets: `npx wrangler deploy`. To change one, use `npx wrangler secret put <NAME>`.

Check it, which also creates the tables:

```bash
curl https://example.com/auth/config
```

## 5. Become the admin

The log has a setup token as long as there is no admin. Watch it, and open your app or repeat the call above until the token is printed (each new instance of the Worker prints it once), or look in the Worker's logs in the dashboard:

```bash
npx wrangler tail
```

With it, add the sign-in providers, then sign in with the address in `INITIAL_ADMIN_EMAIL`: see [First setup](../../docs/server.md#first-setup).

## Updating

```bash
npm install @madauth/server@latest
```

```bash
npx wrangler deploy
```

If the new version serves another file under `/.well-known/`, [Upgrading](../../docs/upgrading.md) says so: add a route for it to `wrangler.jsonc`.

The first request after a deploy upgrades the tables if the new version needs it. See [Cloudflare D1](../../docs/server.md#cloudflare-d1) for backups and rolling back.

## On your machine

`wrangler dev` runs the Worker with a local D1 database, without a Cloudflare account. Put the settings for it into `.dev.vars`, which Git ignores: a `MADAUTH_SIGNING_KEY` as in step 3, and the values that differ, e.g. for an app on port 3000 that passes `/auth` and `/.well-known` on to `http://localhost:8787`:

```
MADAUTH_ISSUER=http://localhost:3000
ALLOWED_ORIGINS=http://localhost:3000
```

```bash
npx wrangler dev --port 8787
```

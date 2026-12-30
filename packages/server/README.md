# @madauth/server

The server of [madAuth](https://github.com/inouiw/madAuth), a self-hostable alternative to Cognito / Auth0: Google, GitHub, Microsoft, Apple, Facebook, X, OpenID Connect providers (GitLab, LinkedIn, Slack, …), e-mail & password, e-mail link, passkeys, the authenticator app (TOTP) and SMS codes, with madAuth sessions; it is also an OpenID Connect provider for other applications. Users are stored in SQLite, Postgres, MySQL, MariaDB, DynamoDB or a database of your own, and its keys can stay in AWS KMS. It runs with Node, in Docker, on AWS Lambda, on Azure Functions or inside your own Node server.

The browser side is [`@madauth/web`](https://www.npmjs.com/package/@madauth/web).

## Run it

With Node.js 22.13 or newer:

```bash
npm install @madauth/server
```

```bash
npx @madauth/server init
```

```bash
npx @madauth/server start --env-file .env
```

`init` asks a few questions and writes the configuration to `.env`, with a new signing key, then prints the next steps. Give it your address to become the first admin (`INITIAL_ADMIN_EMAIL`), who manages claims and sign-in methods from your app. `start` runs the server on port 8787. See [Getting started](https://github.com/inouiw/madAuth/blob/main/docs/getting-started.md).

With Docker:

```bash
docker run --rm -p 8787:8787 --env-file .env -v madauth-data:/data ghcr.io/inouiw/madauth-server
```

Or inside your own Node server:

```ts
import { createApp, loadConfig } from '@madauth/server';

const app = createApp(await loadConfig(process.env)); // a Hono app: app.fetch(request) → response
```

The package also contains self-contained bundles for AWS Lambda (`dist/standalone/lambda.mjs`) and Azure Functions (`dist/standalone/azure.mjs`). On Cloudflare Workers, your Worker exports `@madauth/server/cloudflare`: see [the template](https://github.com/inouiw/madAuth/blob/main/deploy/cloudflare/README.md).

## Entry points

| Import | Contents |
| --- | --- |
| `@madauth/server` | `createApp`, `loadConfig`, the store adapter types and the SQL schema |
| `@madauth/server/verify` | verify a madAuth session, or a user's [API key](../../docs/api-keys.md), in your own backend |
| `@madauth/server/webhook` | verify webhook calls in your receiver |
| `@madauth/server/sqlite` | the SQLite store |
| `@madauth/server/dynamodb` | the Amazon DynamoDB store |
| `@madauth/server/postgres` | the Postgres store |
| `@madauth/server/mysql` | the MySQL and MariaDB store |
| `@madauth/server/d1` | the Cloudflare D1 store |
| `@madauth/server/node`, `/lambda`, `/azure`, `/cloudflare` | hosting entry points |
| `@madauth/server/testing` | a contract test suite for custom store adapters |

## Documentation

- [Getting started](https://github.com/inouiw/madAuth/blob/main/docs/getting-started.md): set up madAuth on your machine, step by step.
- [Running the madAuth server](https://github.com/inouiw/madAuth/blob/main/docs/server.md): the configuration, Google Cloud Console setup, the sign-in methods and their policies, passkeys, the authenticator app, resetting a user's sign-in, webhooks, hosting and custom store adapters.
- [Password security](https://github.com/inouiw/madAuth/blob/main/docs/password-security.md), [Passkey security](https://github.com/inouiw/madAuth/blob/main/docs/passkey-security.md), [Authenticator app security](https://github.com/inouiw/madAuth/blob/main/docs/authenticator-security.md) and [Several sign-in methods](https://github.com/inouiw/madAuth/blob/main/docs/sign-in-methods.md): what the server does to protect accounts. [Third-party client security](https://github.com/inouiw/madAuth/blob/main/docs/third-party-client-security.md): how chat apps such as Claude and ChatGPT connect without getting more than the user gave them.

---

Created by David Neuy and
[contributors](https://github.com/inouiw/madAuth/graphs/contributors).

## License

MIT

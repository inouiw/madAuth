# Deploying the madAuth server

Templates that host the madAuth server in your own cloud account, one folder per target. Each one runs the
same server; they differ in where the users are stored and how the secrets are kept.

| Target | Folder | Google / GitHub sign-in | E-mail & password | Users stored in |
| --- | --- | --- | --- | --- |
| AWS Lambda | [`aws/`](aws/README.md) | yes | yes | DynamoDB |
| Google Cloud Run | [`google-cloud/`](google-cloud/README.md) (Terraform; not deployed yet) | yes | yes | Cloud SQL for PostgreSQL |
| Docker (any VM or container host) | [`docs/server.md`](../docs/server.md#docker) | yes | yes | SQLite on a volume, [Postgres](../docs/server.md#postgres), or [MySQL or MariaDB](../docs/server.md#mysql-and-mariadb) |
| Cloudflare Workers | [`cloudflare/`](cloudflare/README.md) | yes | yes, with the Workers Paid plan | [D1](../docs/server.md#cloudflare-d1) |
| Azure Functions | [`docs/server.md`](../docs/server.md#azure-functions) | yes | needs a database | [Postgres](../docs/server.md#postgres), [MySQL or MariaDB](../docs/server.md#mysql-and-mariadb) or a [custom store adapter](../docs/server.md#custom-store-adapter) |

More templates (Azure, Docker with HTTPS) will be added next to these.

## Wherever you host it

- **Serve madAuth from your app's origin.** Route `/auth/*` and `/.well-known/*` of your app's domain to the
  server (a CloudFront behavior, a reverse proxy rule, …). Then madAuth's cookies are first-party, and
  `MADAUTH_ISSUER` is your app's origin, e.g. `https://example.com`.
- **E-mail & password, the e-mail link and SMS codes need a webhook receiver** that sends the e-mails (and the SMS), e.g. one of
  the [ready-made ones](https://github.com/inouiw/madAuth-webhooks) for Amazon SES, SendGrid, Postmark or Twilio.
- **On a host you run yourself (Docker, Node), harden the server process:** a read-only file system, no
  capabilities, no core dumps, no swap. See [Hardening](../docs/server.md#hardening).
- **Limit requests per IP address** in front of the server (WAF, reverse proxy): madAuth's brute-force
  protection is per account. See [Password security](../docs/password-security.md).

madauth.com itself is deployed with the AWS template: see [`site/infra`](../site/infra/README.md).

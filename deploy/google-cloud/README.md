# madAuth on Google Cloud (Terraform)

Runs the madAuth server on Cloud Run, with the users in Cloud SQL for PostgreSQL and the secrets in Secret Manager. At low traffic it costs about [$10 a month](#cost), nearly all of it for the database.

> **Not deployed yet.** The template is checked with `terraform validate`, with tests against a mocked Google Cloud, and by running the published image with the same settings against a local Postgres. It has not yet run in a real project. If a step doesn't work as described, please [open an issue](https://github.com/inouiw/madAuth/issues).

What it creates ([`main.tf`](main.tf)):

- **A Cloud Run service** that runs the published image `ghcr.io/inouiw/madauth-server`, with 1 vCPU and 512 MB, from no instance without traffic up to two. It is public, since browsers call it; madAuth checks the `Origin` of every request itself (`ALLOWED_ORIGINS`).
- **A Cloud SQL instance** with PostgreSQL 17, daily backups and point-in-time recovery for seven days. It is protected from deletion, and when it is deleted all the same, a last backup stays for 30 days. madAuth creates and upgrades its tables by itself at the start; instances that start at the same time take turns.
- **A private way to the database.** The server connects through Cloud Run's Cloud SQL connection, a Unix socket in the container. Google checks the service account's IAM role and encrypts the connection (mutual TLS). The instance has a public address, but nobody can use it directly: no network is authorized, and it accepts only Cloud SQL's connectors.
- **The database password** in Secret Manager. Terraform makes it up and never writes it into its state.
- **A service account** for the server, which may connect to this database and read the server's own secrets, and nothing else.

One secret is made outside of Terraform, by [`scripts/bootstrap-secrets.sh`](scripts/bootstrap-secrets.sh): the **signing key**, with which madAuth signs the sessions and the webhook calls. Terraform's state would hold it in plain text, and it must outlive a `terraform destroy`: without it, nothing encrypted in the database can be read.

**The keys are in the server's memory** (`MADAUTH_KEY_SERVICE=local`), since madAuth has no key service for Google Cloud KMS yet ([#74](https://github.com/inouiw/madAuth/issues/74)). Whoever can read the secret, or the running server's memory, can sign sessions for anyone, so give nobody else access to the project. madAuth warns about this at every start.

## What you need

- A Google Cloud project with billing, best one of its own for madAuth, and the role Owner in it.
- The [gcloud CLI](https://cloud.google.com/sdk/docs/install), [Terraform](https://developer.hashicorp.com/terraform/install) 1.11 or newer, and Node.js 22.13 or newer, which makes the keys. [Cloud Shell](https://shell.cloud.google.com) has gcloud and Node; check `terraform version` there.
- Your app's origin, e.g. `https://example.com`, where `/auth/*` and `/.well-known/*` will be routed to madAuth (see [step 4](#4-put-it-behind-your-apps-origin)).
- For Google sign-in: a [Google OAuth client](../../docs/server.md#google-cloud-console-setup). For GitHub: a [GitHub OAuth App](../../docs/server.md#github-oauth-app-setup).
- For e-mail & password: a webhook receiver that sends the e-mails, see [below](#a-webhook-receiver-on-cloud-run).

## 1. Get the template

```bash
git clone https://github.com/inouiw/madAuth.git
```

```bash
cd madAuth/deploy/google-cloud
```

Sign in, once for gcloud and once for Terraform:

```bash
gcloud auth login
```

```bash
gcloud auth application-default login
```

Without Terraform installed, run it with Docker. Use this in place of `terraform` in every step below:

```bash
docker run --rm -it -v "$PWD:/w" -w /w -v "$HOME/.config/gcloud:/root/.config/gcloud:ro" hashicorp/terraform:1.17.3
```

## 2. Create the signing key

With your project's ID (not its name):

```bash
scripts/bootstrap-secrets.sh my-project
```

It turns on the APIs that the template uses and stores a new key set as the secret `madauth-signing-key`: an ES256 key for the sessions and an Ed25519 key for the webhook calls. The keys go straight into Secret Manager and are never printed. The secret stays in the region `europe-west1`; for another region or another name, pass the same values that you will set in step 3: `scripts/bootstrap-secrets.sh my-project europe-west3 my-auth`.

## 3. Configure and deploy

```bash
cp terraform.tfvars.example terraform.tfvars
```

Set your values in `terraform.tfvars`:

| Variable | Default | |
| --- | --- | --- |
| `project_id` | required | The project's ID |
| `image` | required | The server's image with a pinned version, `ghcr.io/inouiw/madauth-server:<version>` of the newest [release](https://github.com/inouiw/madAuth/releases) |
| `issuer` | required | Your app's origin (`MADAUTH_ISSUER`), e.g. `https://example.com` |
| `region` | `europe-west1` | Of everything. Later it can't be changed without a new database. |
| `name` | `madauth` | Of the service, the instance and the service account: 6 to 30 characters, and at most 71 together with the project's ID and the region |
| `allowed_origins` | the issuer | A list, e.g. `["https://example.com", "https://admin.example.com"]` |
| `webhook_url`, `webhook_events` | none; e-mail & password's e-mails | The [webhook receiver](#a-webhook-receiver-on-cloud-run) and what it handles |
| `environment` | `{}` | More settings of the server, each under its own name, see [all settings](../../docs/server.md#configuration). `INITIAL_ADMIN_EMAIL` makes you the first admin. |
| `secret_environment` | `{}` | Settings whose values are secrets in Secret Manager, e.g. [`WEBHOOK_SECRET`](#a-shared-webhook-secret) |
| `signing_key_version` | `"1"` | Which version of the signing key's secret is used, see [Rotating the keys](#rotating-the-keys) |
| `database_tier` | `db-f1-micro` | The database's machine, see [Cost](#cost) |
| `database_high_availability` | `false` | A standby in a second zone |
| `database_password_version` | `1` | Raise it for a new database password |
| `min_instances`, `max_instances` | `0`, `2` | Each instance opens up to 10 database connections: `db-f1-micro` allows 25 in all, `db-g1-small` 50. |
| `ingress` | `all` | `internal-and-cloud-load-balancing` behind a load balancer |
| `deletion_protection` | `true` | Of the database, against Terraform and in the console |

Then deploy. Creating the database takes about ten minutes.

```bash
terraform init
```

```bash
terraform apply
```

If the apply fails with *Permission denied*, or with *Caller does not have required permission to use project* (403, `USER_PROJECT_DENIED`), a new role or a newly enabled API hasn't reached every part of Google Cloud yet; the second happens in a project made minutes ago. Run `terraform apply` again after a minute: it keeps what exists, creates the rest and replaces a failed service.

The output `url` is the server's own address. Check it:

```bash
curl "$(terraform output -raw url)/health"
```

**Terraform's state** is in `terraform.tfstate` in this folder. It holds no secret, but Terraform needs it for every later change: keep it, or [store it in a Cloud Storage bucket](https://developer.hashicorp.com/terraform/language/backend/gcs) if several people deploy.

## 4. Put it behind your app's origin

madAuth's cookies must be first-party, so browsers must reach the server on your app's origin, or at least on [the same site](../../docs/server.md#how-it-works). The `run.app` address alone doesn't do: every `run.app` host is a site of its own. Choose one:

- **Your own reverse proxy** (nginx, Caddy, Cloudflare, your framework's server) in front of your app: forward `/auth/*` and `/.well-known/*` to the output `url`. Send the `run.app` host as the `Host` header, or Cloud Run answers 404, and pass the `Origin` and `Cookie` headers through. For the [list of sessions](../../docs/server.md#seeing-and-ending-sessions), pass the browser's address in a header of its own, which the proxy always sets (nginx: `proxy_set_header X-Client-IP $remote_addr;`), and set `CLIENT_IP_HEADER = "x-client-ip"` under `environment`; otherwise the list shows the proxy's address. No further cost.
- **A global external Application Load Balancer**, when your app is behind one already, or for Cloud Armor's [rate limits per IP address](https://cloud.google.com/armor/docs/rate-limiting-overview). A new one costs about $18 a month. Add madAuth as a backend:

  ```bash
  gcloud compute network-endpoint-groups create madauth --region europe-west1 --network-endpoint-type serverless --cloud-run-service madauth
  ```

  ```bash
  gcloud compute backend-services create madauth --global --load-balancing-scheme EXTERNAL_MANAGED --custom-request-header 'X-Client-IP:{client_ip_address}'
  ```

  ```bash
  gcloud compute backend-services add-backend madauth --global --network-endpoint-group madauth --network-endpoint-group-region europe-west1
  ```

  Then route the paths `/auth/*` and `/.well-known/*` of your host to the backend `madauth` in the load balancer's URL map. In `terraform.tfvars`, set `ingress = "internal-and-cloud-load-balancing"`, so that nobody goes around it, and `CLIENT_IP_HEADER = "x-client-ip"` under `environment`, so that the list of sessions shows the browsers' addresses and not the load balancer's.
- **A subdomain of your app's domain** with a [Cloud Run domain mapping](https://cloud.google.com/run/docs/mapping-custom-domains), e.g. `auth.example.com` for an app on `app.example.com`. No further cost, but Google calls it a preview that isn't ready for production, and it exists only in some regions (`europe-west1` is one, `europe-west3` isn't). Set `issuer = "https://auth.example.com"` and `allowed_origins = ["https://app.example.com"]`, and, for your app's backend to receive the session cookie, `COOKIE_DOMAIN = ".example.com"` under `environment` (every subdomain then receives it). Verify the domain, and map it; the command prints the DNS records to add:

  ```bash
  gcloud domains verify example.com
  ```

  ```bash
  gcloud beta run domain-mappings create --service madauth --domain auth.example.com --region europe-west1 --project my-project
  ```

**Not Firebase Hosting:** its rewrites to Cloud Run [remove every cookie](https://firebase.google.com/docs/hosting/manage-cache#using_cookies) but one named `__session`, so nobody would stay signed in.

After a change in `terraform.tfvars`, run `terraform apply`.

## 5. Add Google or GitHub, and become the first admin

Google and GitHub are providers in madAuth's store, which an admin adds; the sign-in dialog then shows their buttons by itself. Until the first admin exists, the server prints a setup token in its log at every start:

```bash
gcloud run services logs read madauth --region europe-west1 --project my-project --limit 100 | grep madauth_setup_
```

With it, add a provider:

```bash
curl -X POST https://example.com/auth/admin/providers/add -H 'Authorization: Bearer madauth_setup_…' -H 'Content-Type: application/json' \
  -d '{"kind":"github","clientId":"Ov23li…","clientSecret":"…"}'
```

The answer's `callbackUrl` is what the provider needs: an authorized redirect URI of the Google client, or the GitHub OAuth App's authorization callback URL. Switch the provider on:

```bash
curl -X POST https://example.com/auth/admin/settings/set -H 'Authorization: Bearer madauth_setup_…' -H 'Content-Type: application/json' \
  -d '{"methods":{"github":{"allowAsSignInMethod":true,"secondFactor":"none"}}}'
```

`methods` lists every method that is on, so with e-mail & password from a webhook receiver, name `password` as well (see [Sign-in methods](../../docs/server.md#sign-in-methods)).

Then sign in to your app with the address in `INITIAL_ADMIN_EMAIL`. Once the address is proven, you have the role `admin`, and the setup token stops working. From then on, admins manage the providers with `Madauth.admin` or in `Madauth.showAdminDialog()`. Give a second user the role, too, so that one admin can help the other. See [The first admin](../../docs/server.md#the-first-admin).

## Try it without a domain

To see the deployment work before you route a domain to it, use this repository's demo on your machine: its development server passes `/auth` and `/.well-known` on to Cloud Run, so to the browser everything is `http://localhost:3000`.

1. Deploy with `issuer = "http://localhost:3000"`.
2. Create a [GitHub OAuth App](../../docs/server.md#github-oauth-app-setup) with the callback URL `http://localhost:3000/auth/providers/github/callback`.
3. In the repository's root, install the dependencies and start the demo with the output `url`:

   ```bash
   npm ci
   ```

   ```bash
   MADAUTH_SERVER=https://madauth-….europe-west1.run.app npm run dev
   ```
4. Do [step 5](#5-add-google-or-github-and-become-the-first-admin) with `http://localhost:3000` in place of `https://example.com`, and sign in at <http://localhost:3000>.

Set your real origin before you let anyone else sign in: with `http://localhost`, the cookies aren't limited to https.

## A webhook receiver on Cloud Run

The template doesn't deploy a receiver: which one you need depends on the service that sends your e-mails. The [ready-made ones](https://github.com/inouiw/madAuth-webhooks) for SendGrid or Postmark ([`sendgrid-postmark-mailer`](https://github.com/inouiw/madAuth-webhooks/tree/main/sendgrid-postmark-mailer)) and Twilio ([`twilio-sms`](https://github.com/inouiw/madAuth-webhooks/tree/main/twilio-sms)) are small Node servers that fit Cloud Run, where they cost nothing without traffic. They check madAuth's calls with its public key, so the two share no secret. With SendGrid, in the same project:

1. Store the API key (paste it and press Enter; it isn't shown), and give the receiver an identity of its own that may read it:

   ```bash
   read -rs KEY && printf %s "$KEY" | gcloud secrets create sendgrid-api-key --project my-project --replication-policy user-managed --locations europe-west1 --data-file -; unset KEY
   ```

   ```bash
   gcloud iam service-accounts create madauth-mailer --project my-project
   ```

   ```bash
   gcloud secrets add-iam-policy-binding sendgrid-api-key --project my-project --role roles/secretmanager.secretAccessor --member serviceAccount:madauth-mailer@my-project.iam.gserviceaccount.com
   ```

2. Deploy it from its source. gcloud offers to turn on the APIs for the build; if the build lacks a permission, give its service account the role `roles/run.builder`, as the message says.

   ```bash
   git clone https://github.com/inouiw/madAuth-webhooks.git
   ```

   ```bash
   gcloud run deploy madauth-mailer --source madAuth-webhooks/sendgrid-postmark-mailer --project my-project --region europe-west1 \
     --no-invoker-iam-check --service-account madauth-mailer@my-project.iam.gserviceaccount.com --max-instances 2 \
     --set-env-vars 'WEBHOOK_KEYS_URL=https://example.com/.well-known/webhook-keys.json,MAIL_FROM=Example <no-reply@example.com>' \
     --set-secrets SENDGRID_API_KEY=sendgrid-api-key:1
   ```

3. Set its address in `terraform.tfvars`, and run `terraform apply`:

   ```hcl
   webhook_url = "https://madauth-mailer-….europe-west1.run.app/webhook"
   ```

### A shared webhook secret

Only for a receiver that checks `v1` signatures with a shared secret instead of the public key. Create the secret, from any folder outside this repository:

```bash
npx --yes @madauth/server@latest generate-webhook-secret | tr -d '\n' | gcloud secrets create madauth-webhook-secret --project my-project --replication-policy user-managed --locations europe-west1 --data-file -
```

```hcl
secret_environment = {
  WEBHOOK_SECRET = { secret = "madauth-webhook-secret", version = "1" }
}
```

To [change it](../../docs/server.md#changing-the-webhook-secret), add a version, set `WEBHOOK_SECRET` to the new one and `WEBHOOK_PREVIOUS_SECRET` to the old one, and apply.

## Upgrading madAuth

Read [Upgrading](../../docs/upgrading.md), set the new version in `image` and run `terraform apply`. Cloud Run starts the new version, which upgrades the tables if needed, and sends it the requests once it answers; if it doesn't start, the old one keeps running. A version that has upgraded the tables can't be taken back by setting the old `image`: an older madAuth refuses a newer database. To go back, restore the database to a moment before the upgrade as well.

Take security updates soon. Watch the repository's releases (**Watch → Custom → Releases**) to hear of them.

## Rotating the keys

**The signing key**, in the three steps of [Rotating the signing key](../../docs/server.md#rotating-the-signing-key). Each step is a new version of the secret with a new key set: add it from standard input, raise `signing_key_version` to the number it prints, and run `terraform apply`, which gives every instance the new set.

```bash
gcloud secrets versions add madauth-signing-key --project my-project --data-file -
```

To see the current set, run `gcloud secrets versions access 1 --secret madauth-signing-key --project my-project` (with the current version's number). Afterwards destroy the old versions (`gcloud secrets versions destroy`): each contains keys, too.

**The database password**: raise `database_password_version` and run `terraform apply`. Until the service has its new version, in about a minute, new database connections fail.

## Cost

About, in US dollars a month, from the list prices for `us-central1` in December 2026 (other regions may cost somewhat more; see [Cloud SQL](https://cloud.google.com/sql/pricing), [Cloud Run](https://cloud.google.com/run/pricing) and [Secret Manager](https://cloud.google.com/secret-manager/pricing)):

| Part | A month |
| --- | --- |
| Cloud SQL, `db-f1-micro` (shared CPU, 0.6 GB), all month | $7.70 |
| 10 GB of SSD storage | $1.70 |
| Backups, $0.08 per GB used | under $1 |
| Cloud Run without `min_instances` | $0 at low traffic: 2 million requests, 180,000 vCPU-seconds and 360,000 GB-seconds are free |
| Secret Manager | $0: six secret versions are free |
| **Together** | **about $10** |

- `db-g1-small` (1.7 GB) costs $25.60 in place of $7.70. Google's service level agreement covers neither of the two: for a production system that must not fail, take a `db-custom-…` machine and `database_high_availability`, which doubles the database's price.
- `min_instances = 1` costs about $10 more, and saves the first visitor after a pause the wait for a start, a few seconds.
- A new load balancer costs about $18 more.

A budget with an alert (**Billing → Budgets & alerts**) tells you when it gets more.

## Tear it down

**This deletes all users.** A last backup of the database stays for 30 days, but only as long as the project exists, and only the signing key makes the encrypted parts of it readable.

1. While the protection is on, `terraform destroy` keeps the database and its password, but not the service, which the next `terraform apply` brings back. Take the protection off with `deletion_protection = false` in `terraform.tfvars`, and apply:

   ```bash
   terraform apply
   ```

2. Delete everything that Terraform created:

   ```bash
   terraform destroy
   ```

3. Delete the signing key, once you are sure that you don't need the backup:

   ```bash
   gcloud secrets delete madauth-signing-key --project my-project
   ```

What you created yourself, e.g. a domain mapping, a load balancer or the webhook receiver, stays until you delete it. If the project was only for madAuth, deleting the project (`gcloud projects delete my-project`) removes everything at once.

## Limits

- **Organizations that forbid public addresses for Cloud SQL** (the policy `constraints/sql.restrictPublicIp`) can't use the template as it is: it relies on the instance's public address, closed to everything but the connectors. With a private address (`ipv4_enabled = false`, a VPC and Direct VPC egress), `DATABASE_URL` has to name the address.
- **Everything is in one region**, and by default the database in one zone.

## Checking a change to the template

What CI runs ([`infra.yml`](../../.github/workflows/infra.yml)); it needs no Google Cloud account:

```bash
terraform fmt -check -recursive && terraform init -backend=false -lockfile=readonly && terraform validate && terraform test
```

# madauth.com infrastructure

The AWS CDK app behind https://madauth.com. One CloudFront distribution serves everything:

| Path | Served from |
| --- | --- |
| `/` | the landing page (`site/dist`) in S3 |
| `/demo/` | the demo (`demo/dist`, built with `DEMO_BASE=/demo/`) in S3 |
| `/demo/mcp`, `/.well-known/oauth-protected-resource/*` | the demo's [MCP server](../../demo/README.md#chat-apps) for Claude and ChatGPT (`demo/mcp/lambda.ts`), its notes in the DynamoDB table `DemoNotes` |
| `/auth/*`, `/.well-known/*` | the demo's madAuth server: the [`MadAuthServer`](../../deploy/aws/README.md) construct, the same template users get |

E-mails (confirmation, password reset) go through the [aws-ses-mailer](https://github.com/inouiw/madAuth-webhooks/tree/main/aws-ses-mailer) of madAuth-webhooks. It sends with SES from `noreply@madauth.com`. Its Function URL has `AWS_IAM` auth: the server signs each call with its role, and the mailer accepts only that role (`MADAUTH_ROLE_ARN`), so there is no webhook secret (see [AWS IAM](../../docs/server.md#aws-iam)).

The app has four stacks:

| Stack | Region | |
| --- | --- | --- |
| `MadAuthSiteZone` | us-east-1 | Route 53 hosted zone of madauth.com |
| `MadAuthSiteCertificate` | us-east-1 | TLS certificate for CloudFront |
| `MadAuthSite` | eu-central-1 | Server, mailer, MCP server, SES identity, S3, CloudFront, DNS records, budget |
| `MadAuthSiteGithub` | eu-central-1 | The role GitHub Actions deploys with (OIDC, no stored keys) |

## Security

Nothing in this folder is secret.

- **Secrets**: the server keeps none in the Parameter Store. Its keys are in AWS KMS, created by the stack (see [deploy/aws](../../deploy/aws/README.md)); they carry no `Project` tag, so the budget doesn't count their $3 a month. There is no webhook secret: the server calls the mailer with its role (AWS IAM), and the deploy fails while `/madauth-site/WEBHOOK_SECRET` exists. The client secrets of the Google client and the GitHub OAuth App are in the providers in DynamoDB, encrypted by KMS.
- **The account ID** comes from the AWS credentials. `cdk.context.json` and `cdk.out/` are not committed.
- **Deploys** run only in the GitHub environment `site`, which only `v*` tags and `main` may use, and need no approval. The deploy role trusts only that environment, so pull requests can't use it.
- **Abuse limits:** the server runs with at most 5 concurrent executions and the mailer with at most 2. The MCP server has no cap of its own (the account's Lambda concurrency quota leaves no room for one): it answers a call without a valid access token at once, and keeps at most 20 notes per user, each for 30 days. A budget alert fires at $8 of the $10/month budget. The budget counts only the costs tagged `Project=madauth-site`, the tag every resource of the four stacks carries, so the account's other projects don't trip it.

## One-time setup

Run these with AWS credentials for the account (`aws sso login`). First install and build:

```bash
npm ci && npm run build -w packages/server -w site && DEMO_BASE=/demo/ npm run build -w demo
```

```bash
cd deploy/aws && npm ci && npm run build && cd ../../site/infra && npm ci
```

1. **Bootstrap CDK** in both regions:

   ```bash
   npx cdk bootstrap aws://<account>/eu-central-1 aws://<account>/us-east-1
   ```

2. **Create the hosted zone** (every command synthesizes the whole app, so it needs the madAuth-webhooks checkout of step 5 too), then copy the four name servers from the output `NameServers` to madauth.com's settings at domaindiscount24. Wait until `dig NS madauth.com` shows them.

   ```bash
   npx cdk deploy MadAuthSiteZone
   ```

3. **Create a Google OAuth client** in the Google Cloud Console (Web application):
   - Authorized JavaScript origin: `https://madauth.com`.
   - Authorized redirect URI: `https://madauth.com/auth/providers/google/callback`.

   **Create a GitHub OAuth App** too ([GitHub → Settings → Developer settings → OAuth Apps](https://github.com/settings/developers)), with the homepage URL `https://madauth.com`, the redirect URI `https://madauth.com/auth/providers/github/callback` and **Expire user access tokens** unticked. Without one, the demo has no GitHub button.

   Both are added as providers after the deploy (step 6). madauth.com's are the Google client `644214582-l1r8ltvhodf6r9g6fani7lkna6jjkonu.apps.googleusercontent.com` and the OAuth App `Ov23li2uG4jiIjo0voxj`; client IDs are public.

4. **Store the secrets.** The server needs none of its own any more (`WEBHOOK_AUTH=aws-iam`: no webhook secret, the mailer checks the server's role); the script only checks that no old ones are left:

   ```bash
   AWS_REGION=eu-central-1 WEBHOOK_AUTH=aws-iam ../../deploy/aws/scripts/bootstrap-secrets.sh /madauth-site
   ```

5. **Deploy everything.** It needs a checkout of [madAuth-webhooks](https://github.com/inouiw/madAuth-webhooks), next to this repository by default; pass `-c webhooksDir=<path>` for another place:

   ```bash
   npx cdk deploy --all -c alertEmail=you@example.com
   ```

6. **Add Google and GitHub** as providers. Until the first admin exists, the server's log (CloudWatch, `MadAuthSite-MadAuthFunction…`) shows a setup token; with it, or later as an admin on madauth.com/demo (`Madauth.admin.addProvider`), add both with their client IDs and secrets, and switch them on with `setSettings`. See [Providers](../../docs/server.md#providers).

7. **Activate the cost allocation tag**, so the budget sees the costs. The key `Project` appears in the billing data up to 24 hours after the deploy; then run:

   ```bash
   aws ce update-cost-allocation-tags-status --cost-allocation-tags-status TagKey=Project,Status=Active
   ```

   Until it is active, the budget counts nothing (Billing → Cost allocation tags shows the status).

8. **Set the login page and let chat apps connect** to the demo's MCP server: as an admin on madauth.com/demo, run

   ```js
   await Madauth.admin.setSettings({
     loginUrl: '/demo/',
     thirdPartyClients: {
       hosts: ['claude.ai', 'chatgpt.com'],
       resources: ['https://madauth.com/demo/mcp'],
       scopes: ['notes:read', 'notes:write', 'profile', 'email'],
       consentUrl: '/demo/',
     },
   });
   ```

   `loginUrl` is where madAuth sends people to sign in for another application (a chat app, an OpenID Connect client) or to approve a device. Without it that is `/`, here the landing page, which has no sign-in dialog: whoever isn't signed in already gets stuck there.

   Both are in the store, like the providers: a fresh table needs them again. See [Chat apps](../../demo/README.md#chat-apps).

9. **Leave the SES sandbox.** In the SES console (eu-central-1), go to **Account dashboard** → **Request production access**. Until AWS grants it, e-mails only reach verified addresses.

10. **Set up GitHub deploys:**
   - Create the environment `site` and limit it to tags `v*` and the branch `main`. Add yourself as required reviewer if deployments should wait for approval; the deployments of [automatic security releases](../../docs/releasing.md#security-updates) then wait too.
   - Add the variable `AWS_DEPLOY_ROLE_ARN` (the output `DeployRoleArn` of `MadAuthSiteGithub`) and the secret `ALERT_EMAIL`.
   - If the account already has a GitHub OIDC provider (an account can only have one), deploy `MadAuthSiteGithub` with `-c githubOidcProviderArn=<its ARN>`.
   - The role trusts the repository by GitHub's ids (`githubOwnerId` and `githubRepoId` in `cdk.json`, from `gh api repos/inouiw/madAuth --jq '[.owner.id, .id]'`), not by name: a repository with "immutable subject claims" on identifies itself by the ids, and a repository that later takes over the name can't deploy. Without the ids the role trusts the name, and a repository with immutable claims fails with "Not authorized to perform sts:AssumeRoleWithWebIdentity".

## Deploying

[`deploy-site.yml`](../../.github/workflows/deploy-site.yml) deploys `MadAuthSite` on every release tag (`v*`). You can also run it by hand from the Actions tab. It builds the server, the landing page and the demo from the tagged commit.

After changing `deploy/aws`, run `npm run build` there and `npm install` here, so this app uses the new version.

## Checking a deployment

```bash
curl https://madauth.com/.well-known/jwks.json
```

Then sign in at https://madauth.com/demo/ with Google, with GitHub and with e-mail & password.

```bash
curl -i -X POST https://madauth.com/demo/mcp
```

answers `401` with `Bearer resource_metadata="https://madauth.com/.well-known/oauth-protected-resource/demo/mcp", …` in `x-amzn-remapped-www-authenticate` (the Lambda Function URL renames `WWW-Authenticate`; chat apps find the metadata at its well-known URL).

Then sign out at https://madauth.com/demo/ and add `https://madauth.com/demo/mcp` as a custom connector in Claude or ChatGPT: connecting opens madauth.com/demo/ with the sign-in dialog, then the consent dialog.

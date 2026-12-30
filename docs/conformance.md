# OpenID Connect conformance

How madAuth's [OpenID Connect provider](server.md#openid-connect-provider) does in the OpenID Foundation's [conformance suite](https://gitlab.com/openid/conformance-suite), and how to run it again. The run is local, in Docker: madAuth is **not certified**. Certification takes a run of the hosted suite at www.certification.openid.net against a public server, and a fee ([#111](https://github.com/inouiw/madAuth/issues/111)).

## The result

Run on 31 December 2026 with version 5.3.6 of the suite (`release-v5.3.6`), against madAuth 0.7.16, with discovery and applications registered beforehand (`static_client`):

| Plan | Passed | Warning | Review | Skipped | Failed |
| --- | --- | --- | --- | --- | --- |
| Config OP, with an RS256 key | 1 | 0 | 0 | 0 | 0 |
| Basic OP, as the suite sends it | 2 | 0 | 2 | 4 | **27** |
| Basic OP, with PKCE added on the way | 20 | 7 | 4 | 4 | 0 |

**madAuth does not pass the Basic OP plan as it is, because it requires PKCE.** The suite sends no `code_challenge` (but in one test, which passes), and madAuth refuses such a request with `invalid_request`: that is the reason for all 27 failures. OpenID Connect does not require PKCE of an application, so madAuth refuses requests the profile allows. This is deliberate: RFC 9700 (section 2.1.1) recommends PKCE for applications with a secret too. An application that can't send PKCE can't use madAuth as its provider. Keycloak and node-oidc-provider leave PKCE to the application when it has a secret, unless an administrator requires it.

To see what lies behind that, the plan runs a second time with a small proxy in front of madAuth that adds a `code_challenge` to the authorization request, and the `code_verifier` to the token request, where the suite sends none. madAuth itself is the same. That second result says how the rest of the provider does; it is not one the OpenID Foundation would certify.

**The Config OP plan needs an [RS256 key](server.md#rs256-id-tokens).** OpenID Connect Discovery wants RS256 among the algorithms of the ID token. A server with the usual ES256 key alone doesn't offer it, and the plan's one test fails.

"Review" means that the suite wants a person to look at the page it recorded; the notes say what it showed. "Skipped" is what the suite does for an optional feature the server doesn't offer.

### Config OP

| Module | Result |
| --- | --- |
| `oidcc-discovery-endpoint-verification` | PASSED |

### Basic OP

| Module | As the suite sends it | With PKCE added | Note on the result with PKCE |
| --- | --- | --- | --- |
| `oidcc-server` | FAILED | WARNING | The ID token has `claims`, which the test did not ask for: the test user is an admin, and madAuth puts what admins attach to a user into every token (note 1). |
| `oidcc-response-type-missing` | PASSED | PASSED |  |
| `oidcc-userinfo-get` | FAILED | PASSED |  |
| `oidcc-userinfo-post-header` | FAILED | PASSED |  |
| `oidcc-userinfo-post-body` | FAILED | PASSED |  |
| `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` | FAILED | PASSED |  |
| `oidcc-scope-profile` | FAILED | WARNING | Of the scope `profile`, madAuth knows the `name` only; OpenID Connect makes every one of these claims optional. |
| `oidcc-scope-email` | FAILED | WARNING | The address is in the ID token, not only in the user info (note 1). |
| `oidcc-scope-address` | SKIPPED | SKIPPED | The scope is not supported. |
| `oidcc-scope-phone` | SKIPPED | SKIPPED | The scope is not supported. |
| `oidcc-scope-all` | SKIPPED | SKIPPED | The scopes `address` and `phone` are not supported. |
| `oidcc-alternate-happy-flow` | FAILED | WARNING | As `oidcc-scope-email`. |
| `oidcc-display-page` | FAILED | PASSED |  |
| `oidcc-display-popup` | FAILED | PASSED |  |
| `oidcc-prompt-login` | FAILED | REVIEW | A person has to look at the page: it was the login page, and the second `auth_time` was later. |
| `oidcc-prompt-none-not-logged-in` | FAILED | PASSED |  |
| `oidcc-prompt-none-logged-in` | FAILED | PASSED |  |
| `oidcc-max-age-1` | FAILED | REVIEW | As `oidcc-prompt-login`. |
| `oidcc-max-age-10000` | FAILED | PASSED |  |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | FAILED | PASSED |  |
| `oidcc-id-token-hint` | FAILED | PASSED |  |
| `oidcc-login-hint` | FAILED | PASSED |  |
| `oidcc-ui-locales` | FAILED | PASSED |  |
| `oidcc-claims-locales` | FAILED | PASSED |  |
| `oidcc-ensure-request-with-acr-values-succeeds` | FAILED | WARNING | No `acr` in the ID token: madAuth defines no such levels and says in `amr` how the user signed in. |
| `oidcc-codereuse` | FAILED | PASSED |  |
| `oidcc-codereuse-30seconds` | FAILED | WARNING | The code is refused, but the access token from its first use keeps working (note 2). |
| `oidcc-ensure-registered-redirect-uri` | REVIEW | REVIEW | A person has to look at the page: it was madAuth's error page, without a redirect. |
| `oidcc-ensure-post-request-succeeds` | FAILED | PASSED |  |
| `oidcc-server-client-secret-post` | FAILED | PASSED |  |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | SKIPPED | SKIPPED | Request objects are refused with `request_not_supported`, which the profile permits. |
| `oidcc-claims-essential` | FAILED | WARNING | The `claims` parameter is ignored, as the discovery document says (`claims_parameter_supported: false`). |
| `oidcc-ensure-request-object-with-redirect-uri` | REVIEW | REVIEW | As `oidcc-ensure-registered-redirect-uri`. |
| `oidcc-refresh-token` | FAILED | PASSED |  |
| `oidcc-ensure-request-with-valid-pkce-succeeds` | PASSED | PASSED |  |

1. OpenID Connect Core (section 5.4) has the claims of a scope in the user info when there is an access token; the suite says itself that more in the ID token does not violate the specification. madAuth has them in both, so an application needs no second request. Leaving them out now would break the applications that read them there.
2. RFC 6749 (section 4.1.2) says a server *should* revoke the tokens a code gave when the code comes a second time. madAuth's access tokens are signed and checked without asking madAuth, so they can't be taken back; they work for 15 minutes at most. The refresh token of that sign-in stays too. Whoever has a stolen code can't use it without the PKCE verifier.

The plan's tests that need dynamic client registration (`oidcc-idtoken-signature`, `oidcc-idtoken-unsigned`, `oidcc-request-uri-unsigned-supported-correctly-or-rejected-as-unsupported`) are not part of a run with registered applications.

## Running it again

You need Docker, `openssl` and Node 22 or newer. Build the server, then run the suite:

```bash
npm run build -w packages/server
```

```bash
npm run conformance
```

It takes about a minute and a half; the first time, Docker downloads about 750 MB of images (2.5 GB on disk). The script starts the suite, its database and madAuth in containers named `madauth-conformance-*`, registers the applications, runs the three plans through the suite's REST API, prints each result with the reasons for those that don't pass, and removes the containers and their network. The images stay. It needs no `.env` file, no entry in `/etc/hosts` and no trusted certificate: the suite listens on a free port of `127.0.0.1` alone, and everything else stays on the containers' own network.

- It fails when a result differs from [`expected.json`](../scripts/conformance/expected.json), which lists every module, or when a module is missing or new. When a change to madAuth or a new version of the suite changes a result on purpose, update that file and the tables above.
- `npm run conformance -- --out <dir>` also writes the results as tables (`results.md`) and with the suite's whole logs (`conformance.json`).
- `npm run conformance -- --only prompt` runs only the modules whose name contains `prompt`.
- The suite's version is `SUITE_VERSION` in [`run.mjs`](../scripts/conformance/run.mjs).

What stands in for the app is in [`op.mjs`](../scripts/conformance/op.mjs): https with a self-signed certificate, the proxy that adds PKCE, and a login page with a plain form that calls `/auth/password/signin`. The suite's scripted browser can't run madAuth's dialog, so the run doesn't test it.

CI doesn't run the suite: a check of every pull request would depend on GitLab's image registry and 750 MB of downloads, for a protocol that rarely changes and that the unit tests cover with the `openid-client` library. Run it after a change to the provider's endpoints, and before a release that has one.

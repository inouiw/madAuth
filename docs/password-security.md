# Password security

How madAuth protects e-mail & password accounts, for app developers and for whoever runs the server. Each section links to the code that implements it. The tests that check these rules mention this file, so update it when you change them.

## Hashing

Passwords are hashed with **scrypt** from Node's built-in `node:crypto`, with N = 2^15, r = 8, p = 3, a 16-byte random salt and a 64-byte key. This is one of the equivalent settings [OWASP recommends](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt). It needs 32 MB per hash instead of 128 MB for N = 2^17, so several sign-ins at once can't run a small container out of memory. scrypt needs no native module, so it works in every hosting target.

- A hash is stored as `scrypt$15$8$3$<salt>$<hash>`. The parameters are part of the hash, so they can be raised later: after a successful sign-in, a hash with older parameters is replaced by a new one.
- Passwords are compared in constant time.
- Passwords are Unicode-normalized (NFC) before hashing, so the same password typed on different keyboards matches.
- Hashing takes about 200 ms on one CPU core. Give an AWS Lambda function at least 256 MB of memory. On Cloudflare Workers it needs the Paid plan, see [Cloudflare Workers](server.md#cloudflare-workers).

Code: [`packages/server/src/password.ts`](../packages/server/src/password.ts).

### Why madAuth hashes, and not the store

Auth0's custom-database scripts work the other way round: the customer's database checks the password itself. That lets a customer keep an existing user table with its own hash format as the source of truth. The price is that every implementation has to get hashing, equal timing, throttling and verification right.

madAuth keeps all of this in one tested place. A [store adapter](server.md#custom-store-adapter) only saves records, so it is short and can't weaken the security. Moving existing users with their old hashes into madAuth may later get an optional hook that checks a legacy hash on the first sign-in and then rehashes the password.

## Password rules

As [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) recommends, a new password is checked for its length and against passwords that are easy to guess, not for the kinds of characters in it:

- **Length:** at least `minLength` characters (default 8) and at most 256, counted in characters, not bytes.
- **Easy to guess:** [zxcvbn-ts](https://zxcvbn-ts.github.io/zxcvbn/) rates the password from 0 to 4, and it needs at least `minScore` (default 2). The rating knows about 49,000 common passwords, keyboard patterns, repeats, dates, l33t and passwords close to these, and counts the user's e-mail address and name as easy to guess. This replaces a list of forbidden passwords you'd have to keep up to date. Only the first 64 characters are rated (a longer password is strong anyway), which keeps the rating at about 0.1 s even for 256 characters: it runs on the server's main thread, before any per-account limit.
- **No rules like "one digit and one symbol":** they make users pick `Password1!`, which zxcvbn rates 0.

Spaces and any Unicode characters are allowed, and leading and trailing spaces are kept. Admins set both rules while the server runs, see [Password rules](server.md#password-rules); they apply to sign-up, reset, a change and a password a user adds, and only to new passwords. The rating runs inside madAuth, so the password is never sent anywhere. A reset checks the new password before the link or code is used, so a refused password doesn't use them up.

Code: `checkPasswordPolicy` in [`password.ts`](../packages/server/src/password.ts) and [`strength.ts`](../packages/server/src/strength.ts).

## E-mail addresses

Addresses are looked up trimmed and lower-cased, so `Ada@Example.com` and `ada@example.com` are the same account. The address is kept as typed for display and for sending e-mails.

## No account enumeration

Nobody should be able to find out through madAuth whether an address has an account:

- Sign-in answers `invalid_credentials` both for an unknown address and for a wrong password, and its message says so ("E-mail or password is wrong, or there is no account for this address"): true in every case, and it tells nothing apart. For an unknown address the password is still hashed against a dummy hash, so the answer takes as long. Which of them it is, the address's owner can have e-mailed: see [The sign-in hint](sign-in-methods.md#the-sign-in-hint).
- Sign-up, "send the confirmation e-mail again" and "send a reset e-mail" always answer `202`. The address is hashed before it is looked up, so sign-up takes as long for new and existing addresses.
- A reset e-mail only goes to an address that has a password: "Forgot password?" resets a password and never adds one, as with Firebase Auth or Auth0. A user who signs in with Google alone gets an e-mail that says how they sign in instead (`email.send_password_reset_no_password`, with their sign-in methods), so they are not left waiting; the answer is the same `202`. This needs `email.send_password_reset_no_password` in `WEBHOOK_EVENTS`: without it no e-mail is sent, so the answer comes faster than for an address with a password and the two can be told apart. Keep it in the list unless your receiver can't send this e-mail. The dialog's "Forgot password?" form says it too, to everyone, so it reveals nothing.
- Signing up with an address that already has a confirmed account sends its owner a "you already have an account" e-mail instead of revealing anything to the person signing up. This needs `email.send_already_registered` in `WEBHOOK_EVENTS`. Without it no e-mail is sent, so the answer comes faster than for a new address and the two can be told apart: keep it in the list unless your receiver can't send this e-mail.
- An address that signed up but never confirmed can sign up again: the latest sign-up sets the password, and only the latest e-mail works. This prevents someone from blocking an address by signing it up first. The same holds for a confirmed address that has no sign-in method yet (an app sign-up whose app was never set up, a Google sign-up that was interrupted): the password sign-up takes the confirmation back, so its password doesn't sign in (`403 email_unverified`) until its own e-mail is used. A sign-up through an OpenID Connect provider that doesn't vouch for the address waits for its e-mail the same way, and the provider's account goes with it when another sign-up for the address starts (see [OpenID Connect provider setup](server.md#openid-connect-provider-setup)).

Two things are still visible:

- After five wrong passwords for an address, the answer becomes `too_many_attempts`, and after ten wrong e-mail codes `codes_locked`. Both only happen for existing accounts. Per-IP limits in front of madAuth (see below) make this slow to use.
- A Google sign-in with the address of a password user is refused with `other_method`, which says that the address signs in with a password. Google has verified that the person owns the address, so this tells the owner, not a stranger. See [Authenticator app security](authenticator-security.md#a-method-signs-in-only-users-who-have-it).
- While a sign-up method is switched off, confirming an address with a code answers `method_disabled` for an address with a pending sign-up of that method, instead of using the code up: the link and the code keep working once the method is on again. This shows only while the method is off, and only for addresses nobody has confirmed.
- While your [webhook](server.md#webhooks) receiver is down, "send a reset e-mail" and "send the confirmation e-mail again" fail with `temporarily_unavailable` for existing accounts, but answer `202` for unknown addresses, which get no e-mail. Answering `202` for existing accounts too would leave users waiting for an e-mail that never comes. Sign-up is not affected: every sign-up sends an e-mail, so it fails the same way for every address.

## Sign-up check

Your webhook receiver can refuse sign-ups, e.g. to allow only company addresses or to block disposable ones (`user.signing_up`). It runs before anything is stored, and it fails closed: if the receiver does not answer, nobody can sign up. Its refusal message is shown to the user as it is, so don't put anything in it that the user shouldn't see.

Code: [`packages/server/src/routes/password.ts`](../packages/server/src/routes/password.ts).

## Brute force

- Failed sign-ins are counted per account. From the fifth failure on, each further attempt must wait: 1 second, then 2, 4, 8 … up to 15 minutes. Meanwhile the answer is `429 too_many_attempts`, even with the right password. A successful sign-in resets the count. An attempt is counted before the password is checked, so attempts sent at the same time can't get around the wait; all but one of them are answered `429`.
- Each account gets at most one e-mail per minute, so nobody can flood an inbox through madAuth. The answer is the same whether or not an e-mail was sent.
- Absurdly long passwords (over 1024 characters) are rejected before hashing.

**Limit requests per IP address in front of madAuth** too, e.g. in your reverse proxy, load balancer, API Gateway or a WAF. madAuth can't do this reliably itself: it runs stateless on several instances, and only the proxy knows the client's real address.

Code: [`packages/server/src/routes/lockout.ts`](../packages/server/src/routes/lockout.ts), shared with the [authenticator app](authenticator-security.md#brute-force).

## Links and codes in e-mails

The confirmation and reset e-mails contain a link and a 6-digit code. The link is the easiest way; the code helps when the e-mail is read on another device.

- The link token is 32 random bytes. Only its SHA-256 is stored, so a copy of the database contains no usable links.
- The code is stored as an HMAC-SHA256 with the key service's hash key (derived from the signing key, see [Signing key](server.md#signing-key)). A plain hash of a 6-digit number could be reversed by trying all million values; without the key this is not possible.
- The link and the code share one record. It expires after 24 hours for a confirmation and after 30 minutes for a reset.
- They work once. The record is deleted when it is used, and the number of deleted records decides, so two requests with the same link can't both succeed.
- After 5 wrong codes the record is deleted, and the link stops working too. Attempts sent at the same time count one by one.
- Wrong codes are also counted per account, across e-mails. After 10 wrong codes in a row the account's codes stop working (`429 codes_locked`), also the right one, while the links in its e-mails keep working. Using a link or a right code sets the count back. Without this, asking for a new e-mail every minute would buy five new guesses each time: about 7,200 a day against the million possible codes.
- The lock lifts by itself after an hour, and each further lock lasts twice as long as the one before, up to a day; a link or a right code starts over at an hour. So an app whose e-mails carry only the code (see [E-mails without a link](styling.md#e-mails-without-a-link)) doesn't lock people out for good, while someone guessing gets about 10 codes a day: a chance of about 0.4 % a year to hit one. The other side: someone who keeps entering 10 wrong codes for an address each time the lock lifts keeps that user's codes locked, for a day at a time. A user with a password, a passkey or a provider still signs in that way, and a link lifts the lock at once; a user who signs in only with e-mail codes, from an app whose e-mails carry no link, can't sign in while it lasts. An admin's [reset of their sign-in](server.md#resetting-a-users-sign-in) starts the count over.
- A new e-mail replaces the previous one for the same purpose; older links and codes stop working.
- The link points to the app page that asked for it (`redirectTo`), which must be on an origin in `ALLOWED_ORIGINS`. The token is in the URL's **hash** (`#madauth_reset=…`). Browsers never send the hash to servers or in the `Referer` header, and `Madauth.initialize` removes it from the address bar right away.

The count also covers accounts that were never confirmed. Someone who signs up with another person's address, to guess the code sent to that person, is stopped after 10 guesses; the owner can still sign up later and confirm with the link.

Code: `issueVerification`, `consumeLinkToken` and `consumeCode` in [`packages/server/src/users.ts`](../packages/server/src/users.ts).

## E-mail confirmation

A new account can't sign in until its address is confirmed (`403 email_unverified`); the dialog then offers to send the e-mail again. Confirming with the link or the code signs the user in. A completed password reset also confirms the address, since it proves access to the inbox.

## Sessions

Password users get the same madAuth session as Google users: a signed JWT in an HttpOnly cookie, with `sub` = `usr_<id>` and `amr: ["pwd"]` (`["pwd", "otp"]` when the [authenticator app](authenticator-security.md#the-second-step) was the second step). It also carries `sv`, the user's session version.

A password reset increases the session version and deletes the user's unused confirmation link and code. The madAuth server then rejects older sessions when the app checks them (`GET /auth/session`, e.g. on page load), and doesn't [renew](server.md#sessions) them. With a policy that asks for the authenticator app, a reset ends in the app's code step as well: the inbox alone does not sign in.

**Limit:** your own backends usually check the JWT offline with [`createSessionVerifier`](server.md#verifying-the-session-in-your-backend), without asking madAuth. They accept an older session token until it expires, and with it the [claims](server.md#claims) it was issued with. That is `SESSION_TTL` at the longest (8 hours by default): after it, a session only continues if the madAuth server renews it, and it does not renew a session that a reset has ended. A shorter `SESSION_TTL` shortens this window without making users sign in more often.

### Changing the password

A signed-in user changes their password with the current one and a new one (`POST /auth/password/change`, `Madauth.password.change`, or "Change" on the password in `Madauth.showManageSignInMethodsDialog()`). The current password proves who they are, as at GitHub, so it takes no [recent sign-in](sign-in-methods.md#only-within-two-minutes-of-signing-in); it is counted like a sign-in (see [Brute force](#brute-force)), so a stolen session can't be used to guess it faster. The new password is checked against the rules first, so a refused one doesn't count as an attempt. No second factor is asked for: the session passed it when the user signed in, and the new password alone signs in nowhere the old one didn't.

The change increases the session version, which ends the user's other sessions as a reset does, and deletes their unused links and codes (a reset link sent before would otherwise still set a password) (with the same limit for backends that check the token offline). The session that made it gets new cookies for the same sign-in: its sign-in time and `amr` stay, so the change doesn't count as a recent sign-in for the changes that need one. The webhook is told with `user.password_changed`.

Code: `GET /auth/session` in [`packages/server/src/app.ts`](../packages/server/src/app.ts), `/auth/password/change` in [`routes/password.ts`](../packages/server/src/routes/password.ts).

## Cross-site requests

All password endpoints are `POST` requests. madAuth only accepts them from an `Origin` in `ALLOWED_ORIGINS` and answers CORS requests only for those origins. Another site therefore can't sign a visitor in or out, and can't sign them in to an attacker's account (login CSRF).

## Not covered yet

- Checking new passwords against lists of leaked passwords (e.g. Have I Been Pwned).
- Moving users with existing password hashes from another system.

A second factor for the password is covered: the [authenticator app](authenticator-security.md).

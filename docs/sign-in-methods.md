# Several sign-in methods

How a user gets more than one way to sign in, and loses one, for app developers and for whoever runs the server. Each section links to the code that implements it. The tests that check these rules mention this file, so update it when you change them. Which methods the server offers, and which of them sign in on their own, is the [sign-in policy](server.md#sign-in-methods).

## The methods dialog

`Madauth.showManageSignInMethodsDialog()` shows a row for every method, whether the user has it or not, with its status and what they can do:

- **Sign-in methods:** the address, and each method that signs in here. A method an admin switched off has no row, unless the user has it: then the row says that it doesn't sign in at the moment, and offers to remove it. The last way in has no "Remove".
- **Second factors,** only when the policy of a sign-in method asks for one: a passkey, the authenticator app and SMS codes, with a badge that says "Required" (a method the user has always asks for one), "Enabled" (the user has one) or "Off". A passkey or the app that signs in on its own as well is managed in the first section, and counts here too. With more than one, the user picks the one to be asked for first.
- **Recovery,** for a user with the app: the recovery codes left, a warning from 3 on, and new ones.
- **Sessions:** see [Sessions](server.md#sessions).

`Madauth.methods.overview()` returns the same for a page of your own: see [Building your own login screen](custom-ui.md#a-users-sign-in-methods-madauthmethods).

Code: [`methods-view.ts`](../packages/web/src/methods-view.ts), `overview` in [`scopes/methods.ts`](../packages/web/src/scopes/methods.ts).

## Signing up with one, adding more

A user signs up with one method: a password, Google, GitHub, Microsoft, Apple, Facebook, X, an OpenID Connect provider, the e-mail link, the authenticator app, or a passkey (the app and a passkey alone confirm the address by e-mail first, see [Signing up with a passkey](passkey-security.md#signing-up-with-a-passkey)). While signed in, they can add more: a passkey, a password, the e-mail link, Google, GitHub, Microsoft, an OpenID Connect provider, the app. Each of them then signs the user in, as long as the admin allows the method as a sign-in method (`allowAsSignInMethod`). A user with a password and a passkey can sign in with either; one with Google and the app (allowed on its own) with either.

A method is only ever added while signed in, never by signing in:

- A sign-in with a method the user doesn't have, for their address, is refused as before: `403 other_method` names how the address signs in (`methods`), and an e-mail link or a password sign-up for it gets `email.send_already_registered`. Whoever controls a Google, GitHub or OpenID Connect account with the user's address must not get past their password, their passkeys or their app. See [GitHub sign-in security](github-security.md#a-method-signs-in-only-users-who-have-it).
- The one takeover that remains is of a sign-up nobody finished, as before: nobody has proven it.

So adding a method needs both: the signed-in user, and the method itself (the provider's sign-in, the passkey's ceremony, the new password, the inbox the user's address already proved).

Code: `linkProviderAccount` in [`routes/oauth.ts`](../packages/server/src/routes/oauth.ts), `/auth/password/add`, `/auth/email-link/add`, `/auth/passkey/register/*`.

## Only within two minutes of signing in

A sensitive change made with a session is refused with `401 reauth_required` more than two minutes after the user signed in: the session's `auth_time`, which renewals keep. The time is the one of the token the user was read from (the session token, or the renewal token that renewed it), so another user's token in the same request can't make the sign-in look recent. A session someone took over (a stolen cookie, an unlocked computer) must not let them add a way in that outlives it, nor take one away. The user signs in again, a full sign-in with their second factor if their policy asks for one (madAuth's dialog asks them to, and goes back to the change after), and the change follows.

What it covers:
- adding a sign-in method (a password, the e-mail link, a passkey, Google, GitHub, Microsoft, Apple, Facebook, X, an OpenID Connect provider) and removing one;
- setting up the authenticator app or a phone, replacing or removing them, and new recovery codes (these take a code from the app or the phone as well);
- asking to change the address (see [Changing the address](#changing-the-address));
- making an API key, and deleting the account;
- the admin API's changes: claims, settings, providers, a user's sign-in reset.

A change of several steps checks it when it starts, and its own state finishes it: the setup of the app or a phone (its setup cookie), a passkey's ceremony, a provider's redirect. Replacing or removing the phone starts with the code to the current number (`Madauth.sms.send()`), which the setup or the removal then takes. Two minutes rather than one, since after a sign-in with an SMS code the next SMS can only go a minute later.

Exempt: changing the password, which takes the current one instead (see [Changing the password](password-security.md#changing-the-password)); an API key with the scope for the admin API (a key has no sign-in; making one takes the recent sign-in), the [setup token](server.md#first-setup), and what only takes access away: revoking an API key, an admin revoking a user's key, signing out.

Code: `recentUser` in [`routes/helpers.ts`](../packages/server/src/routes/helpers.ts), `auth_time` in [`tokens.ts`](../packages/server/src/tokens.ts).

## Google, GitHub and OpenID Connect providers

A signed-in user adds Google, GitHub, Microsoft, Apple, Facebook, X or an OpenID Connect provider through the provider's own sign-in (also an account whose address the provider doesn't vouch for, or one without an address: the signed-in user is the proof, and the address is only noted): the button with `purpose: 'link'` (in the dialog, "Connect" on the provider's row). With One Tap / FedCM, the browser gets an ID token and `POST /auth/providers/google/link` adds it; with the redirect flows, `/start?link=1` remembers the user in the flow's state, the callback checks that the same user is still signed in at that browser, adds the account and returns with `#madauth_linked=google`. The provider's account may have another address than the user: it signs in by its own id (`sub`, GitHub's user id, Microsoft's tenant and object id), and its address is noted on the account (`email` in `GET /auth/methods`). An account that signs in another user stays theirs (`409 account_taken`).

Removing GitHub takes its authorization back at GitHub, with the token kept from its last sign-in, as deleting the account does; removing Apple gives the refresh token back to Apple the same way (see [Apple security](apple-security.md#giving-the-authorization-back)). Removing Google leaves the app among the user's connected apps at Google.

## Enterprise connections

A user in the domain of an [enterprise connection](server.md#enterprise-connections) gets it as a method by signing in with it, not by adding it here: the company's identity provider vouches for the address, so the account that has it, confirmed, is theirs. It is listed with the connection's name. A user who removes it has it again after the next sign-in at the company.

## Removing a method

`POST /auth/methods/remove` (`Madauth.methods.remove(id)`) removes a password, Google, GitHub, Microsoft, Apple, Facebook, X, an OpenID Connect provider, the e-mail link or a passkey. The authenticator app takes a code from it (`Madauth.authenticator.remove`), and the phone one sent to it.

- **Not the last way in.** A method can't go when the user would have no method left that the admin allows as a sign-in method (`403 only_method`): nobody could sign in as them, and a sign-up for their address could take the user over. A method switched off by the admin doesn't count, nor one the server is not configured for (e.g. GitHub without its OAuth App). A user who can't sign in now anyway (every method of theirs is switched off) is not locked out by the removal.
- **Not the last second factor a policy requires.** See [Passkey security](passkey-security.md#removing-a-passkey).

The account a user signed up with is no different: it can go once another method signs them in. Two removals at once can't both take the last ways in: a removal that finds the user without a way in afterwards puts its account back and answers `only_method`.

## Changing the address

A user has one address. A signed-in user changes it to another (`POST /auth/email/change`, `Madauth.email.change`; madAuth's dialog has "Change" on the address's row in "Sign-in methods"). The server offers it when its webhook takes `email.send_email_change` (listed in `WEBHOOK_EVENTS`); `/auth/config` says so (`email.change`). `npx @madauth/server init` lists it, and `email.send_email_changed`, with every e-mail method, so a new server has it from the start; your receiver must send both.

1. **Asking** takes a sign-in within the last two minutes, like adding a method: someone with a session they took over must not move the account to their own inbox. It sends a link and a 6-digit code to the new address (`email.send_email_change`); nothing changes yet. An address another account has gets the same answer, and its owner gets `email.send_already_registered`, so nobody learns here which addresses have an account. An address whose sign-up nobody finished counts as free. One e-mail a minute per user, as for the other e-mails (`429 too_soon`).
2. **Confirming** proves the new inbox: the link works in any browser (`#madauth_change=`, handled by `Madauth.initialize`, whose result then has `emailChanged`), the code only where the user is signed in (`Madauth.email.confirmChange`). Both are valid for 24 hours, and the codes lock after wrong tries like the other e-mails' codes. The address changes and counts as confirmed. A sign-up nobody finished for the new address is dropped; one somebody proved meanwhile keeps it (`409 email_taken`).
3. **After the change** the former address gets `email.send_email_changed`, a notice without the new address (its domain may have a new owner who should not learn it), and the webhook gets `user.email_changed` with `previousEmail`. The links still pending for the user (a password reset, an e-mail sign-in) stop working. The sessions go on: each shows the new address at its next check, and the renewal tokens carry it from then on.

The user keeps their id (`sub`), methods, second factors, claims and roles. A password, a passkey and the e-mail link sign in with the new address. Google, GitHub and the other providers sign in by their own account id, so they go on as before; their noted address stays theirs. Apps that keep their own records per user should key them by the id, not the address.

Code: [`routes/email-change.ts`](../packages/server/src/routes/email-change.ts), `changeEmail` in [`users.ts`](../packages/server/src/users.ts).

## The sign-in hint

Someone who can't sign in often doesn't know why: the wrong address of several, a password where they signed up with a passkey, or no account at all. The page must not say which, or anyone could find out who has an account (see [No account enumeration](password-security.md#no-account-enumeration)). So a sign-in that fails says all of it ("Email or password is wrong, or there is no account for this address"), and madAuth's dialog offers "Email me how I sign in" under it: the answer goes to the address, which only its owner reads.

`POST /auth/email/sign-in-hint` (`Madauth.email.sendSignInHint`) answers `202` for every address:

- **An address that signs in** gets `email.send_sign_in_hint` with the user's methods (`methods`, e.g. `["passkey"]`), as the "you already have an account" e-mail has them.
- **An address nobody signs in with** gets `email.send_no_account`: one madAuth doesn't know, or one whose sign-up nobody finished (its unproven password is not named: it may be someone else's). An unknown address may be a stranger's, so a receiver that should never write to strangers leaves the type out of `WEBHOOK_EVENTS`: such an address then gets nothing, and the dialog says that no e-mail within a few minutes means there is no account.
- **One e-mail a minute per address,** as for the other e-mails: a user's are counted together, and for an unknown address madAuth notes the time under a hash of the address (a `verification` record without a user; the address itself is not stored). Within that minute nothing is sent, and the answer is the same. The notes of earlier addresses go as new ones are made.

The server offers it when its webhook takes `email.send_sign_in_hint`; `/auth/config` says so (`email.signInHint`: `all` or `accounts`). `npx @madauth/server init` lists both types with every e-mail method; your receiver must send them.

What is still visible: without `email.send_no_account` in the list, an address without an account is answered at once, and one with an account after your receiver took the e-mail, so the answer time tells them apart, as for the other optional e-mails (see [No account enumeration](password-security.md#no-account-enumeration)): keep the type in the list unless your receiver must not write to strangers. And while your receiver is down, the request fails with `temporarily_unavailable` for an address that would get an e-mail, and answers `202` for one that gets none. With both types in the list that is every address, so nothing shows.

Code: [`routes/sign-in-hint.ts`](../packages/server/src/routes/sign-in-hint.ts), `claimNoAccountMail` in [`users.ts`](../packages/server/src/users.ts), `sendSignInHint` in [`madauth-login.ts`](../packages/web/src/madauth-login.ts).

## Losing every way in

A user who lost every way in, or a second factor they can't sign in without, can't change their methods: that takes a sign-in. An admin [resets their sign-in](server.md#resetting-a-users-sign-in) instead: all their methods and second factors go, their sessions end, and the address counts as unconfirmed. The user then signs up again like anyone whose sign-up nobody finished, with any method that is on, and keeps their id, claims and roles. Whoever proves the address next gets the account, so the admin checks who is asking first.

A user who lost the inbox as well (their domain expired, say) can't change the address themselves: that takes a sign-in. The admin gives the reset a new address (`newEmail`): the user gets it, unconfirmed, and signs up again with it. The former address is not told, as its inbox may now be a stranger's.

Code: `resetSignIn` in [`users.ts`](../packages/server/src/users.ts), `/auth/admin/sign-in/reset` in [`app.ts`](../packages/server/src/app.ts).

## What the webhook is told

`user.method_added` and `user.method_removed`, with the `method` (and for a passkey its `id` and `name`, for a provider the provider's `email`). Setting up or removing the app or a phone stays `user.second_factor_enabled` and `user.second_factor_disabled`. A reset is one `user.sign_in_reset`, with the admin as `by`, not a removal per method; with a new address it comes after `user.email_changed` (with `by`). A user's own address change is `user.email_changed` with `via` (`link` or `code`).

## Not covered yet

- Adding a method by signing in with it, but for enterprise connections: an address that has a password never gets Google by a Google sign-in, also when Google verified the address.
- Revoking Google's grant when Google is removed.

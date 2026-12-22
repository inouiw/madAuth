/** Hash parameter the server uses to report a failed redirect sign-in (`#madauth_error=<code>`). */
export const REDIRECT_ERROR_PARAM = 'madauth_error';
/** Hash parameter that says what a redirect sign-in still needs (`#madauth_next=passkey`, `authenticator`, `sms`, `second-factor-setup` or `passkey-setup`). */
export const REDIRECT_NEXT_PARAM = 'madauth_next';
/** Next to it: which second factors can finish the step, comma-separated (`madauth_factors=authenticator,sms`). */
export const REDIRECT_FACTORS_PARAM = 'madauth_factors';
/** Next to the error and the next step: which method's sign-in it is (`madauth_method=github`). Servers before 0.5 send none. */
export const REDIRECT_METHOD_PARAM = 'madauth_method';
/** After a redirect that added the provider to the signed-in user's methods (`#madauth_linked=github`). */
export const REDIRECT_LINKED_PARAM = 'madauth_linked';
/**
 * Next to `madauth_next=email-confirmation` (a provider that doesn't vouch for the address): where the
 * confirmation e-mail went, masked (`l•••@example.com`).
 */
export const REDIRECT_EMAIL_PARAM = 'madauth_email';

/**
 * Hash parameters of the links in madAuth's e-mails (`#madauth_verify=<token>`, `#madauth_reset=<token>`,
 * `#madauth_signin=<token>`, `#madauth_change=<token>` for a new address).
 */
export const VERIFY_LINK_PARAM = 'madauth_verify';
export const RESET_LINK_PARAM = 'madauth_reset';
export const SIGNIN_LINK_PARAM = 'madauth_signin';
export const CHANGE_LINK_PARAM = 'madauth_change';

/**
 * Cookie in which the server tells when the session expires (seconds since 1970). It stays for as long as
 * the session can be renewed, so a time in the past means "renew before use".
 */
export const EXPIRY_COOKIE = 'madauth_session_expires';

import type { EmailTexts } from './madauth.js';
import type { BuiltInMethodId } from './methods.js';
import type { MadauthErrorCode, SecondFactor } from './result.js';
import { coreDe, coreEn, languageOf, methodTexts } from './strings-core.js';

/**
 * Every text the sign-in dialog shows: the client's (`strings-core.ts`: the methods' names, the buttons and
 * the errors of the redirect sign-ins), and the dialog's own views. `de` has the same shape, so a text that is
 * missing in one language fails the type check. A client without the dialog (`@madauth/web/client`) never
 * loads this file.
 */
export const en = {
  ...coreEn,
  /** Default heading of the dialog, and the button of the sign-in form. */
  signIn: 'Sign in',
  /** Accessible name of the button with the cross. */
  close: 'Close',
  /** Between the providers' buttons (Google, GitHub) and the e-mail & password form. */
  or: 'or',
  otherWays: 'Other ways to sign in',
  /** Above the e-mail link's row on the "Create account" form. */
  otherWaysSignUp: 'Other ways to create an account',
  /** Asking for the address first, on a server with enterprise connections: it leads to the company's sign-in, or on to the other methods. */
  addressFirst: {
    submit: 'Continue',
    hint: 'If your company has its own sign-in, you continue there.',
    /** No connection for the address, and no other method that takes one. */
    none: 'There is no company sign-in for this email address.',
  },
  /** Before the link "madAuth" (to madauth.com) at the bottom of the dialog. */
  by: 'by',
  /** Accessible name of that link: it opens madauth.com in a new tab. */
  madauthLink: 'madAuth, opens in a new tab',
  /** The tooltip of an OpenID Connect provider's button (`continueWith`). */
  useAccount: (name: string) => `Use your ${name} account`,
  /** The sign-in methods: `label` is the text of the button, `description` its tooltip. */
  methods: methodTexts,

  // Fields
  email: 'Email',
  password: 'Password',
  newPassword: 'New password',
  name: 'Name',
  optional: '(optional)',
  code: 'Code',
  minLength: (characters: number) => `At least ${characters} characters.`,
  /** The eye button in a password field; it is a toggle, so the label stays the same while it is pressed. */
  showPassword: 'Show password',
  /** The strength meter under a new password: zxcvbn's score 0 to 4, and a score below what the server needs. */
  strength: {
    label: 'Password strength',
    levels: ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'],
    tooEasy: 'too easy to guess',
  },

  // Buttons and links
  forgotPassword: 'Forgot password?',
  /** Heading and button of the form for a new account. */
  createAccount: 'Create account',
  /** Links between the sign-in and the sign-up form: a question, and the action, which alone is underlined. */
  noAccount: { question: 'No account?', action: 'Create one' },
  haveAccount: { question: 'Already have an account?', action: 'Sign in' },
  backToSignIn: 'Back to sign in',
  back: 'Back',
  sendEmail: 'Send email',
  sendEmailAgain: 'Send the email again',
  /**
   * After `invalid_credentials`: the button that e-mails the address how it signs in, and what the dialog says
   * then. `sentAll`: an address without an account gets an e-mail too; `sentAccounts`: only one with an account.
   */
  signInHint: {
    action: 'Email me how I sign in',
    sentAll: (email: string) => `We sent an email to ${email}. It says how this address signs in, or that it has no account.`,
    sentAccounts: (email: string) =>
      `If ${email} has an account, we sent it an email that says how it signs in. No email within a few minutes means there is no account for this address.`,
  },
  continue: 'Continue',
  setPassword: 'Set password',

  // Headings and texts of the other views
  resetPassword: 'Reset password',
  forgotLead: 'Enter your email address. We will send you a link and a code to choose a new password.',
  /** Under that lead when a provider (Google, GitHub) is one of the methods: its users have no password to reset. `names` is e.g. "Google or GitHub". */
  forgotProviderHint: (names: string) => `Signed up with ${names}? There is no password to reset: use that button instead.`,
  checkInbox: 'Check your inbox',
  /** The check-inbox lead after a confirmation e-mail; the e-mail address is shown between the two parts. */
  inboxLead: {
    before: 'We sent an email to ',
    after: '. Open the link in it, or enter the 6-digit code from the email.',
  },
  /** The same after a password reset e-mail, which keeps its link with `emailTexts: 'code-only'` too. */
  resetInboxLead: {
    before: 'We sent an email to ',
    after: '. Open the link in it, or enter the 6-digit code from the email.',
  },
  emailSentAgain: 'We sent the email again.',
  /** Under the inbox's lead after a sign-in through a provider that doesn't vouch for the address. */
  confirmProviderAddress: (name: string) => `${name} doesn’t confirm this address, so we confirm it once before you sign in with ${name}.`,
  /** After a sign-in through a provider (Microsoft, an OpenID Connect provider) that told no address: the user types one. */
  addressStep: {
    heading: 'Your email address',
    lead: (name: string) => `${name} didn’t tell us your email address. Enter it, and we’ll send you a link and a code to confirm it.`,
  },
  chooseNewPassword: 'Choose a new password',

  // The e-mail link
  emailLink: {
    heading: 'Sign in with an email link',
    /** An unknown address is signed up on first use, so a new user learns that the link makes the account. */
    lead: 'We’ll email you a link to sign in. New here? The link creates your account.',
    /** Under the lead: what the code in the e-mail is for. */
    codeHint: 'The email also has a code, for when you open it on another device.',
    send: 'Send link',
  },
  /** The check-inbox lead after asking for a sign-in link; the e-mail address is shown between the two parts. */
  signInInboxLead: {
    before: 'We sent an email to ',
    after: '. Open the link in it to sign in, or enter the 6-digit code from the email.',
  },

  // The authenticator app
  cancel: 'Cancel',
  loading: 'Loading…',
  /** Label of the field for the code from the app (the e-mail code's label is `code`). */
  appCode: 'Code',
  recoveryCode: 'Recovery code',
  useRecoveryCode: 'Use a recovery code instead',
  useApp: 'Use the authenticator app instead',
  authenticatorHint: 'Enter the 6-digit code from your authenticator app.',
  /** `invalid_credentials` on the authenticator app's own sign-in form. */
  authenticatorInvalid: 'Email or code is wrong. To sign in with an authenticator app, set it up first while signed in another way.',
  /** On the "Create account" form of a sign-up with the app alone. */
  authenticatorSignUpHint: 'You will set up your authenticator app after confirming your email address.',
  /** The second step after a password, Google, GitHub or e-mail link sign-in. */
  authenticatorCode: {
    heading: 'Enter your code',
    lead: 'Enter the code from your authenticator app to finish signing in.',
    /** Setting up a new app while one exists: the current one has to agree. */
    replaceLead: 'Enter the code from your current authenticator app, or a recovery code, to replace it with a new one.',
  },
  authenticatorSetup: {
    heading: 'Set up authenticator app',
    lead: 'Scan this QR code with your authenticator app (e.g. Google Authenticator or 1Password), then enter the code it shows.',
    /** When a sign-in requires the app and the user has none yet. */
    requiredLead:
      'Signing in requires an authenticator app. Scan this QR code with one (e.g. Google Authenticator or 1Password), then enter the code it shows.',
    qrLabel: 'QR code for your authenticator app',
    cantScan: 'Can’t scan? Enter this key in the app:',
    turnOn: 'Turn on',
    startAgain: 'Start again',
    /** What the app will do, from the server's policy, so the user knows what they turn on. `methods` is e.g. "Google or a password" (`methodNames`). */
    effects: {
      secondFactor: (methods: string) => `From then on, signing in with ${methods} also asks for a code from the app.`,
    },
  },
  authenticatorCodes: {
    heading: 'Save your recovery codes',
    lead: 'If you lose your authenticator app, one of these codes signs you in instead. Each works once. Keep them somewhere safe.',
    saved: 'I have saved them',
  },

  // SMS codes as a second factor
  useSms: 'Send a code by SMS instead',
  /** The second step with a code sent to the phone; `phone` is the masked number. */
  smsCode: {
    heading: 'Enter the code from the SMS',
    lead: (phone: string) => `Enter the code we sent to ${phone} to finish signing in.`,
    /** Replacing or removing the number: the current one has to agree. */
    replaceLead: (phone: string) => `Enter the code we sent to ${phone}, your current number, to replace it with a new one.`,
    removeLead: (phone: string) => `Enter the code we sent to ${phone} to remove this number.`,
    sending: 'Sending the code…',
    sendAgain: 'Send the code again',
    sentAgain: 'We sent the code again.',
  },
  smsSetup: {
    heading: 'Add your phone number',
    lead: 'Enter your mobile number. We will send you a code to confirm it.',
    /** When a sign-in requires a second factor and the user has none yet. */
    requiredLead: 'Signing in requires a second factor. Enter your mobile number, and we will send you a code to confirm it.',
    phone: 'Mobile number',
    phoneHint: 'With the country code, e.g. +41 79 123 45 67.',
    sendCode: 'Send code',
    codeLead: (phone: string) => `Enter the code we sent to ${phone}.`,
    confirm: 'Confirm',
    /** In the app's setup during a sign-in, when the server has SMS codes on. */
    usePhone: 'Use your phone number instead',
    /** In the phone's setup during a sign-in: back to the app. */
    useAppInstead: 'Set up an authenticator app instead',
    /** What the phone will do, from the server's policy. */
    effect: (methods: string) => `From then on, signing in with ${methods} can also ask for a code sent to your phone.`,
  },
  // Passkeys
  /** The button at the top of the sign-in view. */
  signInWithPasskey: 'Sign in with a passkey',
  usePasskey: 'Use a passkey instead',
  /** On the "Create account" form of a sign-up with a passkey alone. */
  passkeySignUpHint: 'You will create your passkey after confirming your email address. It signs you in with your fingerprint, face or screen lock.',
  /** Links on the "Create account" form, between the sign-up with a password and the one with a passkey. */
  passkeySignUpInstead: 'Use a passkey instead of a password',
  passwordSignUpInstead: 'Use a password instead',
  /** The second step with a passkey. */
  passkeyStep: {
    heading: 'Confirm with your passkey',
    lead: 'Use your passkey to finish signing in.',
    button: 'Use passkey',
  },
  passkeySetup: {
    heading: 'Create a passkey',
    lead: 'A passkey signs you in with your fingerprint, face or screen lock. It is kept on your device or in your password manager.',
    /** When a sign-in requires a second factor and the user has none yet. */
    requiredLead: 'Signing in requires a second factor. Create a passkey: it uses your fingerprint, face or screen lock.',
    /** In a sign-up with a passkey alone, once the address is confirmed. */
    signUpLead: 'Your email address is confirmed. Create your passkey to finish signing up: it uses your fingerprint, face or screen lock.',
    name: 'Name',
    /** Under the name field. */
    nameHint: 'So you can tell your passkeys apart, e.g. "Laptop".',
    create: 'Create passkey',
    /** In the setup of another factor during a sign-in. */
    useInstead: 'Create a passkey instead',
    /** What the passkey will do, from the server's policy. */
    effect: (methods: string) => `From then on, signing in with ${methods} can also ask for your passkey.`,
    signsIn: 'From then on, it signs you in by itself.',
  },
  /** The signed-in user's sign-in methods. */
  methodsView: {
    heading: 'Sign-in and security',
    /** The first section. */
    signInMethods: 'Sign-in methods',
    lead: 'Set up more than one, so you can still sign in if you lose one.',
    labels: { google: 'Google', github: 'GitHub', password: 'Password', authenticator: 'Authenticator app', 'email-link': 'Email link', passkey: 'Passkeys' } satisfies Record<BuiltInMethodId, string>,
    /** The status of a row: whether the user has the method. */
    configured: 'Configured',
    notSetUp: 'Not set up',
    /** On the row of a method the user has that the server doesn't let sign in (any more). */
    noSignIn: 'You can’t sign in with this at the moment.',
    lastUsed: (date: string) => `Last used ${date}`,
    neverUsed: 'Not used yet',
    remove: 'Remove',
    removeLabel: (name: string) => `Remove ${name}`,
    /** On the rows of the password, the address and the phone. */
    change: 'Change',
    changeLabel: (name: string) => `Change ${name}`,
    /** The row of the user's e-mail address, above their methods. */
    address: 'Email address',
    /** On a provider's row the user doesn't have, e.g. Google. */
    connect: 'Connect',
    /** On the authenticator app's row: opens its view. */
    manage: 'Manage',
    manageLabel: (name: string) => `Manage ${name}`,
    add: 'Add',
    addLabel: (name: string) => `Add ${name}`,
    added: 'Added.',
    removed: 'Removed.',
    passwordChanged: 'Password changed. You are signed out on your other devices.',
    codesReplaced: 'New recovery codes are ready. The old ones no longer work.',
    saved: 'Saved.',
    /** The section of the second factors, and its status. */
    secondFactors: 'Second factors',
    factorStatus: { required: 'Required', enabled: 'Enabled', off: 'Off' },
    /** Which sign-ins ask for one: `methods` as in "Google or a password". */
    asks: (methods: string) => `Signing in with ${methods} also asks for one of these.`,
    asksOnceSetUp: (methods: string) => `Once you set one up, signing in with ${methods} also asks for it.`,
    factorHints: {
      passkey: 'Your fingerprint, face or screen lock.',
      authenticator: 'A code from an app on your phone.',
      sms: 'A code sent to your phone. Less secure: an SMS can be intercepted.',
    } satisfies Record<SecondFactor, string>,
    phone: (phone: string) => `Your number: ${phone}.`,
    /** On the row of a passkey or the app that the server allows only as a second factor. */
    secondFactorOnly: 'Doesn’t sign you in on its own.',
    /** When passkeys sign in too: they are listed in the first section. */
    passkeysAbove: 'Your passkeys above work here too.',
    /** The section of the authenticator app's recovery codes. */
    recovery: 'Recovery',
    recoveryCodes: 'Recovery codes',
    recoveryHint: 'Each one works once instead of a code from your authenticator app.',
    codesLeft: (count: number) => `${count} left.`,
    /** From 3 codes left on: shown as a warning. */
    fewCodesLeft: (count: number) =>
      count === 0
        ? 'No recovery codes left. Get new ones, so you can still sign in if you lose your app.'
        : `Only ${count === 1 ? '1 recovery code' : `${count} recovery codes`} left. Get new ones, so you can still sign in if you lose your app.`,
    newCodes: 'New recovery codes',
    /** The select of the second factor a sign-in asks for first, shown when the user has more than one. */
    askFirst: 'Second factor to ask for first',
    askFirstHint: 'When signing in asks for a second factor, it starts with this one. You can still switch to another.',
    factors: { passkey: 'Passkey', authenticator: 'Authenticator app', sms: 'Code by SMS' } satisfies Record<SecondFactor, string>,
    appReplaced: 'The new authenticator app is set up. The old one no longer works.',
    done: 'Done',
    loading: 'Loading…',
    /** The section at the bottom: where the user is signed in. */
    sessions: {
      heading: 'Sessions',
      lead: 'Where you are signed in. Ending a session signs that device out the next time it checks in, within hours at most.',
      /** A session's browser and system, either of which may be unknown (null). */
      device: (browser: string | null, os: string | null) => (browser && os ? `${browser} on ${os}` : (browser ?? os ?? 'Unknown device')),
      /** Next to the session of the browser the dialog is in. */
      current: 'This browser',
      lastActive: (date: string) => `Last active ${date}`,
      end: 'End',
      endLabel: (device: string) => `End the session on ${device}`,
      endOthers: 'End all other sessions',
      ended: 'Session ended.',
      othersEnded: (count: number) => (count === 1 ? '1 other session ended.' : `${count} other sessions ended.`),
      /** `reauth_required` of ending a session. */
      reauth: 'For your security, sign in again to end a session.',
      /** Instead of the device: the session of someone with the role `impersonate`. */
      impersonation: 'Support access: someone is using the app as you',
      endImpersonation: 'End the support access',
    },
  },
  /** `<madauth-impersonation-banner>`. */
  impersonation: {
    label: 'Impersonation',
    actingAs: (user: string, until?: string) => `You are acting as ${user}${until ? ` until ${until}` : ''}.`,
    end: 'End',
    failed: 'This could not be ended. Please try again.',
  },
  addPassword: {
    heading: 'Add a password',
    lead: 'From then on, you can also sign in with your email address and this password.',
  },
  /** The signed-in user's authenticator app, opened from its row in the methods view. */
  appManage: {
    heading: 'Authenticator app',
    lead: 'Your app gives you a code when you sign in. If you don’t have it at hand, a recovery code works instead.',
    /** The actions, and the heading and button of the code step each one takes. */
    actions: { codes: 'New recovery codes', replace: 'Set up a new app', remove: 'Remove the app' },
    confirmLead: {
      codes: 'Enter a code from your app. Your current recovery codes stop working.',
      replace: 'Enter a code from your current app. The new one replaces it.',
      remove: 'Enter a code from your app to remove it.',
    },
  },
  changePassword: {
    heading: 'Change password',
    lead: 'You stay signed in here. Everywhere else, you are signed out.',
    current: 'Current password',
    submit: 'Change password',
    /** `invalid_credentials`. */
    wrongCurrent: 'The current password is wrong.',
  },
  /** A new address for the signed-in user, opened from the address's row in the methods view. */
  changeEmail: {
    heading: 'Change email address',
    lead: 'We’ll send a link and a code to the new address. Your address changes once you use one of them, and we’ll let your current address know.',
    newEmail: 'New email address',
    send: 'Send confirmation',
    codeLead: { before: 'We sent an email to ', after: '. Enter the 6-digit code from it, or open its link.' },
    confirm: 'Change address',
    /** `too_soon`: one e-mail a minute. */
    tooSoon: 'We sent you an email less than a minute ago. Please wait a minute, then try again.',
    /** `reauth_required`: asking takes a sign-in within the last two minutes. */
    reauth: 'For your security, sign in again to change your email address.',
    changed: (email: string) => `Your email address is now ${email}.`,
    /** After the link in the e-mail made the change at a browser where the user isn't signed in. */
    changedSignIn: (email: string) => `Your email address is now ${email}. Sign in with it.`,
  },
  apiKeysView: {
    heading: 'API keys',
    lead: 'A program that calls an API for you, e.g. a script, sends one of your API keys. It may do what you allowed the key, as long as you may do it yourself.',
    empty: 'You have no API keys.',
    lastUsed: (date: string) => `Last used ${date}`,
    neverUsed: 'Not used yet',
    expires: (date: string) => `Expires ${date}`,
    expired: (date: string) => `Expired ${date}`,
    noExpiry: 'Never expires',
    revoke: 'Revoke',
    revokeLabel: (name: string) => `Revoke ${name}`,
    create: 'Create an API key',
    revoked: 'Revoked.',
    done: 'Done',
    loading: 'Loading…',
  },
  apiKeyCreate: {
    heading: 'Create an API key',
    name: 'Name',
    nameHint: 'What it is for, e.g. “Deploy script”.',
    scopes: 'What it may do',
    /** Without a scope the user may give a key. */
    noScopes: 'There is nothing you can allow an API key to do.',
    expires: 'Expires',
    never: 'Never',
    inDays: (days: number) => (days === 365 ? 'In a year' : `In ${days} days`),
    create: 'Create key',
    /** `reauth_required` while creating a key. */
    reauth: 'For your security, sign in again to create an API key.',
  },
  deviceView: {
    heading: 'Sign in a device',
    lead: 'Enter the code the device shows, e.g. your TV or a command-line tool, to let it sign in as you.',
    code: 'Code',
    codeHint: 'Eight letters, e.g. BCDF-GHJK.',
    continue: 'Continue',
    approveLead: (name: string) => `${name} asks to sign in as you.`,
    codeShown: (code: string) => `The device shows the code ${code}.`,
    /** The user checks the code against the device: a code someone sent them is the one not to approve. */
    warning: 'Approve only if you started this on a device of yours, and the code is the one it shows.',
    approve: 'Approve',
    deny: 'Deny',
    approved: 'The device is signed in. You can close this window.',
    denied: 'The device was refused. You can close this window.',
    done: 'Done',
  },
  consentView: {
    heading: 'Connect an app',
    /** The chat app's name, from its own document, and the host of its client ID, e.g. `claude.ai`. */
    lead: (name: string, host: string) => `${name} (${host}) asks to:`,
    /** Someone could send the user a link to this page: only a connection they started themselves is one to allow. */
    warning: 'Allow only if you just connected this app yourself. It then acts in your name until you disconnect it.',
    allow: 'Allow',
    deny: 'Cancel',
    returning: (name: string) => `Taking you back to ${name}…`,
    /** `reauth_required` while allowing. */
    reauth: 'For your security, sign in again to connect this app.',
  },
  apiKeyCreated: {
    heading: 'Your new API key',
    lead: 'Copy it now: it is shown only this once. Keep it as safe as a password.',
    copy: 'Copy',
    copied: 'Copied.',
    /** The page may not use the clipboard: the key is selected instead. */
    copyByHand: 'It could not be copied here: copy the selected key yourself.',
    done: 'Done',
  },
  /** The admin dialog (`Madauth.showAdminDialog`): the server's sign-in providers. */
  adminView: {
    heading: 'Sign-in providers',
    lead: 'The providers people sign in with, besides email, passkeys and the authenticator app. A new one is off until you switch it on.',
    empty: 'No providers yet.',
    loading: 'Loading…',
    add: 'Add a provider',
    /** A provider's state in the list; `policy` is one of `policies`. */
    on: (policy: string) => `On, ${policy}`,
    off: 'Off',
    policies: { none: 'no second factor', optional: 'second factor optional', required: 'second factor required' },
    kinds: { google: 'Google', github: 'GitHub', microsoft: 'Microsoft', apple: 'Apple', facebook: 'Facebook', x: 'X', gitlab: 'GitLab', linkedin: 'LinkedIn', slack: 'Slack', oidc: 'OpenID Connect', connection: 'Enterprise connection' },
    chooseKind: 'Which kind of provider?',
    kindHints: {
      google: 'One Tap, and with a client secret the redirect sign-in',
      github: 'Through an OAuth App',
      microsoft: 'Personal accounts and Microsoft Entra ID work accounts',
      apple: 'Sign in with Apple, on the web and in iOS apps',
      facebook: 'Through a Meta app with Facebook Login',
      x: 'Through an X app with OAuth 2.0',
      gitlab: 'GitLab.com or your own GitLab instance',
      linkedin: 'Sign In with LinkedIn using OpenID Connect',
      slack: 'Sign in with Slack, for your workspace’s members',
      oidc: 'Keycloak, Okta, Auth0, your company’s own…',
      connection: 'A customer’s own sign-in (Okta, Entra ID, …) for the customer’s email domains',
    },
    domains: 'Email domains',
    domainsHint: 'What follows the “@”, separated by spaces, e.g. “acme.com acme.de”. Only addresses in them sign in; subdomains count only when listed. Make sure they belong to the company.',
    signUp: 'New users get an account',
    signUpHint: 'At their first sign-in. Off: only people who already have an account sign in.',
    connectionNameHint: 'Shown in the users’ list of sign-in methods.',
    startUrl: 'Start link',
    startUrlHint: 'Signs in with this connection directly, e.g. from a tile on the company’s dashboard.',
    teamId: 'Team ID',
    teamIdHint: 'Of the Apple developer account: 10 letters and digits, shown at the top right of the developer portal.',
    keyId: 'Key ID',
    keyIdHint: 'Of the Sign in with Apple key (Certificates, Identifiers & Profiles → Keys).',
    appleKey: 'Private key',
    appleKeyHint: 'The text of the .p8 file Apple gave for the key, from “-----BEGIN PRIVATE KEY-----” to “-----END PRIVATE KEY-----”.',
    bundleIds: 'App IDs',
    bundleIdsHint: 'The bundle identifiers of the iOS and macOS apps that sign in natively, separated by spaces, e.g. “com.example.app”. The Client ID above is the Services ID of the web sign-in.',
    addHeading: (kind: string) => `Add ${kind}`,
    id: 'Id',
    idHint: 'Lowercase letters, digits and dashes, e.g. “gitlab”. It can’t change later.',
    name: 'Name',
    nameHint: 'The button says “Continue with” it.',
    issuer: 'Issuer',
    issuerHint: 'Exactly as the provider’s discovery document names it, e.g. “https://idp.example.com”. It can’t change later.',
    gitlabIssuerHint: 'https://gitlab.com, or your own instance’s address, e.g. “https://gitlab.example.com”. It can’t change later.',
    clientId: 'Client ID',
    clientSecret: 'Client secret',
    secretKept: 'Leave empty to keep the current one.',
    googleSecret: 'Only for the redirect sign-in; without it, Google signs in with One Tap.',
    removeSecret: 'Remove the client secret',
    scopes: 'More scopes',
    scopesHint: 'Separated by spaces; openid, email and profile are always asked for.',
    trustEmail: 'Its addresses are verified',
    trustEmailHint: 'Signs in with addresses it doesn’t mark as verified. Only for a provider whose addresses its operator checks, e.g. your company’s own.',
    tenant: 'Accounts',
    tenants: {
      common: 'Work, school and personal accounts',
      organizations: 'Work and school accounts',
      consumers: 'Personal accounts only',
      single: 'One organization’s accounts',
    },
    choose: 'Choose…',
    tenantId: 'Tenant ID',
    tenantIdHint: 'The directory (tenant) ID of the organization, a GUID from the app registration’s overview.',
    callbackUrl: 'Callback URL',
    callbackHint: 'Register it at the provider as the redirect URI.',
    copy: 'Copy',
    copied: 'Copied.',
    copyByHand: 'It could not be copied here: copy the selected URL yourself.',
    switchOn: 'On as a sign-in method',
    secondFactor: 'Second factor',
    save: 'Save',
    remove: 'Remove',
    added: 'Added.',
    saved: 'Saved.',
    removed: 'Removed.',
    done: 'Done',
    removeHeading: (name: string) => `Remove ${name}?`,
    /** `withIssuer`: an OpenID Connect provider, whose accounts come back only with its issuer. */
    removeLead: (withIssuer: boolean) => `Its users’ accounts stay: adding it again${withIssuer ? ' with the same issuer' : ''} brings their sign-ins back.`,
    /** How many users sign in with the provider and nothing else. */
    stranded: (count: number) =>
      count === 0
        ? 'Everyone who signs in with it has another way to sign in.'
        : `${count === 1 ? '1 user signs' : `${count} users sign`} in with it alone and can’t sign in until it is back, or an admin resets their sign-in.`,
    reauth: 'For your security, sign in again to change the providers.',
  },
  /** `reauth_required`: adding or removing a method needs a recent sign-in. */
  signInAgain: 'Sign in again',

  /** `other_method` with the methods the server named, e.g. "a password", and the provider that was refused, if known. */
  otherMethod: (how: string, instead?: string) => `This email address signs in with ${how}. Use that instead${instead ? ` of ${instead}` : ''}.`,
  /** Between alternatives in a sentence, e.g. the `methodNames` of `otherMethod`. */
  orList: ' or ',

  /** What the dialog shows for an error code. */
  errors: {
    network: 'Could not reach the sign-in service. Please check your connection and try again.',
    verification_failed: 'The sign-in could not be verified. Please try again.',
    email_unverified: 'The email address of this account is not verified.',
    cancelled: 'The sign-in was cancelled.',
    not_initialized: 'Sign-in is not set up on this page.',
    invalid_credentials: 'Email or password is wrong, or there is no account for this address.',
    invalid_email: 'Please enter a valid email address.',
    link_invalid: 'This link is invalid or has expired. Please ask for a new email.',
    code_invalid: 'The code is wrong or has expired.',
    codes_locked: 'Too many wrong codes. Please ask for a new email and use the link in it.',
    method_disabled: 'This way of signing in is switched off at the moment.',
    no_session: 'You are not signed in. Please sign in first.',
    setup_expired: 'The setup took too long. Please start again.',
    challenge_expired: 'The sign-in took too long. Please sign in again.',
    required_by_policy: 'Signing in requires a second factor, so it can’t be removed.',
    code_required: 'Please enter a code from your authenticator app.',
    no_authenticator: 'No authenticator app is set up.',
    only_method: 'This is the only way you sign in, so it can’t be removed. Add another one first.',
    passkey_unknown: 'This passkey is not registered here any more. Sign in another way.',
    passkey_unsupported: 'This browser does not support passkeys.',
    reauth_required: 'For your security, sign in again to change how you sign in.',
    account_taken: 'This account signs in another user. Use another one.',
    already_added: 'You have added this already.',
    method_not_found: 'This sign-in method is gone already.',
    forbidden_origin: 'Passkeys can’t be used on this page.',
    forbidden: 'Only admins can do this.',
    provider_exists: 'There is a provider with this id already.',
    provider_not_found: 'This provider is gone: another admin may have removed it.',
    other_method: 'This email address signs in another way. Use that instead.',
    sso_domain_mismatch: 'The email address of your company account doesn’t belong to your company’s domain, so it can’t sign in here.',
    sso_account_unconfirmed: 'There is an account with your email address that was never confirmed. Confirm the address first, then use your company’s sign-in.',
    sso_sign_up_disabled: 'There is no account for your email address yet. Please ask your administrator.',
    invalid_phone: 'Please enter a valid mobile number with the country code, e.g. +41 79 123 45 67.',
    no_phone: 'No phone number is set up.',
    too_soon: 'We sent a code less than a minute ago. Enter that one, or wait a minute for a new one.',
    scope_not_allowed: 'An API key can only do what you may do yourself.',
    too_many_api_keys: 'You have as many API keys as you can have. Revoke one first.',
    device_code_invalid: 'This code is unknown, has expired or was used already. Check it on the device.',
    api_key_not_found: 'This API key is gone already.',
    session_not_found: 'This session has ended already.',
    email_taken: 'Another account has this email address.',
    same_email: 'This is your email address already.',
    consent_not_found: 'This request is unknown, has expired or was answered already. Start again in the app that asked.',
    connection_not_found: 'This connection has ended already.',
    not_while_impersonating: 'This can’t be changed while you act as another user. End that first.',
    invalid_scopes: 'Something this key should do does not exist any more. Please try again.',
  } satisfies Partial<Record<MadauthErrorCode, string>>,
  /** For every other error code. */
  errorFallback: 'Sign-in is not available right now.',
  /** `email_unverified` after signing in with a password. */
  confirmEmailFirst: 'Please confirm your email address first: open the link in the email we sent you.',
  /** `codes_locked` in a password reset, whose e-mail keeps its link with `emailTexts: 'code-only'` too. */
  resetCodesLocked: 'Too many wrong codes. Please use the link in the email to choose a new password.',
  /** `temporarily_unavailable` when creating an account, and when asking for an e-mail. */
  signUpUnavailable: 'Email & password sign-up is not available right now. Please try again later.',
  emailsUnavailable: 'Sending emails is not available right now. Please try again later.',
  smsUnavailable: 'Sending SMS is not available right now. Please try again later.',
  /**
   * `weak_password` and `too_many_attempts` come with a message from the server that is written for the
   * user, in English. With `weak_password`, `minLength` is set when the password is too short and `minScore`
   * when it is too easy to guess.
   */
  weakPassword: (serverMessage: string, _rule?: { minLength?: number; minScore?: number }) => serverMessage,
  tooManyAttempts: (serverMessage: string) => serverMessage,
};

export type Strings = typeof en;

export const de: Strings = {
  ...coreDe,
  signIn: 'Anmelden',
  close: 'Schließen',
  or: 'oder',
  otherWays: 'Weitere Anmeldemöglichkeiten',
  otherWaysSignUp: 'Weitere Möglichkeiten, ein Konto zu erstellen',
  addressFirst: {
    submit: 'Weiter',
    hint: 'Hat Ihr Unternehmen eine eigene Anmeldung, geht es dort weiter.',
    none: 'Für diese E-Mail-Adresse gibt es keine Unternehmensanmeldung.',
  },
  by: 'von',
  madauthLink: 'madAuth, öffnet in einem neuen Tab',
  useAccount: (name) => `Mit Ihrem ${name}-Konto anmelden`,
  methods: {
    google: { label: 'Weiter mit Google', description: 'Mit Ihrem Google-Konto anmelden' },
    github: { label: 'Weiter mit GitHub', description: 'Mit Ihrem GitHub-Konto anmelden' },
    password: { label: 'E-Mail-Adresse und Passwort', description: 'Mit E-Mail-Adresse und Passwort anmelden' },
    authenticator: { label: 'Authentifizierungs-App', description: 'Einmalcode aus Ihrer Authentifizierungs-App' },
    'email-link': { label: 'E-Mail-Link', description: 'Ohne Passwort per E-Mail anmelden' },
    passkey: { label: 'Passkey', description: 'Mit Fingerabdruck, Gesicht oder Bildschirmsperre anmelden' },
  },

  email: 'E-Mail-Adresse',
  password: 'Passwort',
  newPassword: 'Neues Passwort',
  name: 'Name',
  optional: '(optional)',
  code: 'Bestätigungscode',
  minLength: (characters) => `Mindestens ${characters} Zeichen.`,
  showPassword: 'Passwort anzeigen',
  strength: {
    label: 'Passwortstärke',
    levels: ['Sehr schwach', 'Schwach', 'Mittel', 'Gut', 'Stark'],
    tooEasy: 'zu leicht zu erraten',
  },

  forgotPassword: 'Passwort vergessen?',
  createAccount: 'Konto erstellen',
  noAccount: { question: 'Noch kein Konto?', action: 'Konto erstellen' },
  haveAccount: { question: 'Sie haben bereits ein Konto?', action: 'Anmelden' },
  backToSignIn: 'Zurück zur Anmeldung',
  back: 'Zurück',
  sendEmail: 'E-Mail senden',
  sendEmailAgain: 'E-Mail erneut senden',
  signInHint: {
    action: 'Per E-Mail erfahren, wie ich mich anmelde',
    sentAll: (email) => `Wir haben eine E-Mail an ${email} gesendet. Darin steht, wie sich diese Adresse anmeldet, oder dass sie kein Konto hat.`,
    sentAccounts: (email) =>
      `Falls ${email} ein Konto hat, haben wir eine E-Mail an diese Adresse gesendet, in der steht, wie sie sich anmeldet. Kommt innerhalb weniger Minuten keine E-Mail, gibt es kein Konto für diese Adresse.`,
  },
  continue: 'Weiter',
  setPassword: 'Passwort festlegen',

  resetPassword: 'Passwort zurücksetzen',
  forgotLead:
    'Geben Sie Ihre E-Mail-Adresse ein. Wir senden Ihnen einen Link und einen Bestätigungscode, mit denen Sie ein neues Passwort wählen können.',
  forgotProviderHint: (names) => `Mit ${names} registriert? Es gibt kein Passwort zum Zurücksetzen: Verwenden Sie stattdessen den entsprechenden Button.`,
  checkInbox: 'Posteingang prüfen',
  inboxLead: {
    before: 'Wir haben eine E-Mail an ',
    after: ' gesendet. Öffnen Sie den Link darin oder geben Sie den 6-stelligen Bestätigungscode aus der E-Mail ein.',
  },
  resetInboxLead: {
    before: 'Wir haben eine E-Mail an ',
    after: ' gesendet. Öffnen Sie den Link darin oder geben Sie den 6-stelligen Bestätigungscode aus der E-Mail ein.',
  },
  emailSentAgain: 'Wir haben die E-Mail erneut gesendet.',
  confirmProviderAddress: (name) => `${name} bestätigt diese Adresse nicht, deshalb bestätigen wir sie einmal, bevor Sie sich mit ${name} anmelden.`,
  addressStep: {
    heading: 'Ihre E-Mail-Adresse',
    lead: (name) => `${name} hat uns Ihre E-Mail-Adresse nicht mitgeteilt. Geben Sie sie ein, und wir senden Ihnen einen Link und einen Code, um sie zu bestätigen.`,
  },
  chooseNewPassword: 'Neues Passwort wählen',

  emailLink: {
    heading: 'Mit E-Mail-Link anmelden',
    lead: 'Wir senden Ihnen einen Link zum Anmelden per E-Mail. Neu hier? Der Link erstellt Ihr Konto.',
    codeHint: 'Die E-Mail enthält auch einen Bestätigungscode, falls Sie sie auf einem anderen Gerät öffnen.',
    send: 'Link senden',
  },
  signInInboxLead: {
    before: 'Wir haben eine E-Mail an ',
    after: ' gesendet. Öffnen Sie den Link darin, um sich anzumelden, oder geben Sie den 6-stelligen Bestätigungscode aus der E-Mail ein.',
  },

  cancel: 'Abbrechen',
  loading: 'Wird geladen …',
  appCode: 'Code aus der App',
  recoveryCode: 'Wiederherstellungscode',
  useRecoveryCode: 'Stattdessen einen Wiederherstellungscode verwenden',
  useApp: 'Stattdessen die Authentifizierungs-App verwenden',
  authenticatorHint: 'Geben Sie den 6-stelligen Code aus Ihrer Authentifizierungs-App ein.',
  authenticatorInvalid:
    'E-Mail-Adresse oder Code ist falsch. Um sich mit einer Authentifizierungs-App anzumelden, richten Sie diese zuerst ein, während Sie auf andere Weise angemeldet sind.',
  authenticatorSignUpHint: 'Nach der Bestätigung Ihrer E-Mail-Adresse richten Sie Ihre Authentifizierungs-App ein.',
  authenticatorCode: {
    heading: 'Code eingeben',
    lead: 'Geben Sie den Code aus Ihrer Authentifizierungs-App ein, um die Anmeldung abzuschließen.',
    replaceLead: 'Geben Sie den Code aus Ihrer bisherigen Authentifizierungs-App oder einen Wiederherstellungscode ein, um sie durch eine neue zu ersetzen.',
  },
  authenticatorSetup: {
    heading: 'Authentifizierungs-App einrichten',
    lead: 'Scannen Sie diesen QR-Code mit Ihrer Authentifizierungs-App (z. B. Google Authenticator oder 1Password) und geben Sie dann den Code ein, den sie anzeigt.',
    requiredLead:
      'Für die Anmeldung ist eine Authentifizierungs-App erforderlich. Scannen Sie diesen QR-Code mit einer solchen App (z. B. Google Authenticator oder 1Password) und geben Sie dann den Code ein, den sie anzeigt.',
    qrLabel: 'QR-Code für Ihre Authentifizierungs-App',
    cantScan: 'Scannen nicht möglich? Geben Sie diesen Schlüssel in der App ein:',
    turnOn: 'Einschalten',
    startAgain: 'Neu beginnen',
    effects: {
      secondFactor: (methods) => `Die Anmeldung mit ${methods} fragt dann zusätzlich nach einem Code aus der App.`,
    },
  },
  authenticatorCodes: {
    heading: 'Wiederherstellungscodes speichern',
    lead: 'Wenn Sie Ihre Authentifizierungs-App verlieren, meldet Sie stattdessen einer dieser Codes an. Jeder funktioniert einmal. Bewahren Sie sie sicher auf.',
    saved: 'Ich habe sie gespeichert',
  },

  useSms: 'Stattdessen einen Code per SMS erhalten',
  smsCode: {
    heading: 'Code aus der SMS eingeben',
    lead: (phone) => `Geben Sie den Code ein, den wir an ${phone} gesendet haben, um die Anmeldung abzuschließen.`,
    replaceLead: (phone) => `Geben Sie den Code ein, den wir an Ihre bisherige Nummer ${phone} gesendet haben, um sie durch eine neue zu ersetzen.`,
    removeLead: (phone) => `Geben Sie den Code ein, den wir an ${phone} gesendet haben, um diese Nummer zu entfernen.`,
    sending: 'Code wird gesendet …',
    sendAgain: 'Code erneut senden',
    sentAgain: 'Wir haben den Code erneut gesendet.',
  },
  smsSetup: {
    heading: 'Mobilnummer hinzufügen',
    lead: 'Geben Sie Ihre Mobilnummer ein. Wir senden Ihnen einen Code, um sie zu bestätigen.',
    requiredLead: 'Für die Anmeldung ist ein zweiter Faktor erforderlich. Geben Sie Ihre Mobilnummer ein, und wir senden Ihnen einen Code, um sie zu bestätigen.',
    phone: 'Mobilnummer',
    phoneHint: 'Mit Ländervorwahl, z. B. +41 79 123 45 67.',
    sendCode: 'Code senden',
    codeLead: (phone) => `Geben Sie den Code ein, den wir an ${phone} gesendet haben.`,
    confirm: 'Bestätigen',
    usePhone: 'Stattdessen Ihre Mobilnummer verwenden',
    useAppInstead: 'Stattdessen eine Authentifizierungs-App einrichten',
    effect: (methods) => `Die Anmeldung mit ${methods} kann dann zusätzlich nach einem Code fragen, der an Ihr Mobiltelefon gesendet wird.`,
  },
  signInWithPasskey: 'Mit Passkey anmelden',
  usePasskey: 'Stattdessen einen Passkey verwenden',
  passkeySignUpHint: 'Nach der Bestätigung Ihrer E-Mail-Adresse erstellen Sie Ihren Passkey. Er meldet Sie mit Fingerabdruck, Gesicht oder Bildschirmsperre an.',
  passkeySignUpInstead: 'Passkey statt Passwort verwenden',
  passwordSignUpInstead: 'Stattdessen ein Passwort verwenden',
  passkeyStep: {
    heading: 'Mit Passkey bestätigen',
    lead: 'Verwenden Sie Ihren Passkey, um die Anmeldung abzuschließen.',
    button: 'Passkey verwenden',
  },
  passkeySetup: {
    heading: 'Passkey erstellen',
    lead: 'Ein Passkey meldet Sie mit Fingerabdruck, Gesicht oder Bildschirmsperre an. Er wird auf Ihrem Gerät oder in Ihrem Passwortmanager gespeichert.',
    requiredLead: 'Für die Anmeldung ist ein zweiter Faktor erforderlich. Erstellen Sie einen Passkey: Er verwendet Fingerabdruck, Gesicht oder Bildschirmsperre.',
    signUpLead: 'Ihre E-Mail-Adresse ist bestätigt. Erstellen Sie Ihren Passkey, um die Registrierung abzuschließen: Er verwendet Fingerabdruck, Gesicht oder Bildschirmsperre.',
    name: 'Name',
    nameHint: 'Damit Sie Ihre Passkeys auseinanderhalten können, z. B. „Laptop“.',
    create: 'Passkey erstellen',
    useInstead: 'Stattdessen einen Passkey erstellen',
    effect: (methods) => `Die Anmeldung mit ${methods} kann dann zusätzlich nach Ihrem Passkey fragen.`,
    signsIn: 'Danach meldet er Sie auch allein an.',
  },
  methodsView: {
    heading: 'Anmeldung und Sicherheit',
    signInMethods: 'Anmeldemethoden',
    lead: 'Richten Sie mehr als eine ein, damit Sie sich auch anmelden können, wenn Sie eine verlieren.',
    labels: { google: 'Google', github: 'GitHub', password: 'Passwort', authenticator: 'Authentifizierungs-App', 'email-link': 'E-Mail-Link', passkey: 'Passkeys' },
    configured: 'Eingerichtet',
    notSetUp: 'Nicht eingerichtet',
    noSignIn: 'Damit können Sie sich derzeit nicht anmelden.',
    lastUsed: (date) => `Zuletzt verwendet am ${date}`,
    neverUsed: 'Noch nicht verwendet',
    remove: 'Entfernen',
    removeLabel: (name) => `${name} entfernen`,
    change: 'Ändern',
    changeLabel: (name) => `${name} ändern`,
    address: 'E-Mail-Adresse',
    connect: 'Verbinden',
    manage: 'Verwalten',
    manageLabel: (name) => `${name} verwalten`,
    add: 'Hinzufügen',
    addLabel: (name) => `${name} hinzufügen`,
    added: 'Hinzugefügt.',
    removed: 'Entfernt.',
    passwordChanged: 'Passwort geändert. Auf Ihren anderen Geräten sind Sie abgemeldet.',
    codesReplaced: 'Die neuen Wiederherstellungscodes sind bereit. Die alten funktionieren nicht mehr.',
    saved: 'Gespeichert.',
    secondFactors: 'Zweite Faktoren',
    factorStatus: { required: 'Erforderlich', enabled: 'Aktiviert', off: 'Aus' },
    asks: (methods) => `Die Anmeldung mit ${methods} fragt zusätzlich nach einem davon.`,
    asksOnceSetUp: (methods) => `Sobald Sie einen einrichten, fragt die Anmeldung mit ${methods} zusätzlich danach.`,
    factorHints: {
      passkey: 'Ihr Fingerabdruck, Gesicht oder Ihre Bildschirmsperre.',
      authenticator: 'Ein Code aus einer App auf Ihrem Telefon.',
      sms: 'Ein Code an Ihr Telefon. Weniger sicher: Eine SMS kann abgefangen werden.',
    },
    phone: (phone) => `Ihre Nummer: ${phone}.`,
    secondFactorOnly: 'Meldet Sie nicht allein an.',
    passkeysAbove: 'Ihre Passkeys oben gelten auch hier.',
    recovery: 'Wiederherstellung',
    recoveryCodes: 'Wiederherstellungscodes',
    recoveryHint: 'Jeder funktioniert einmal anstelle eines Codes aus Ihrer Authentifizierungs-App.',
    codesLeft: (count) => `Noch ${count} übrig.`,
    fewCodesLeft: (count) =>
      count === 0
        ? 'Keine Wiederherstellungscodes mehr übrig. Erstellen Sie neue, damit Sie sich auch anmelden können, wenn Sie Ihre App verlieren.'
        : `Nur noch ${count === 1 ? '1 Wiederherstellungscode' : `${count} Wiederherstellungscodes`} übrig. Erstellen Sie neue, damit Sie sich auch anmelden können, wenn Sie Ihre App verlieren.`,
    newCodes: 'Neue Wiederherstellungscodes',
    askFirst: 'Zuerst gefragter zweiter Faktor',
    askFirstHint: 'Fragt die Anmeldung nach einem zweiten Faktor, beginnt sie mit diesem. Sie können trotzdem zu einem anderen wechseln.',
    factors: { passkey: 'Passkey', authenticator: 'Authentifizierungs-App', sms: 'Code per SMS' },
    appReplaced: 'Die neue Authentifizierungs-App ist eingerichtet. Die alte funktioniert nicht mehr.',
    done: 'Fertig',
    loading: 'Wird geladen …',
    sessions: {
      heading: 'Sitzungen',
      lead: 'Hier sind Sie angemeldet. Eine beendete Sitzung meldet das Gerät ab, sobald es sich das nächste Mal meldet, spätestens nach einigen Stunden.',
      device: (browser, os) => (browser && os ? `${browser} unter ${os}` : (browser ?? os ?? 'Unbekanntes Gerät')),
      current: 'Dieser Browser',
      lastActive: (date) => `Zuletzt aktiv am ${date}`,
      end: 'Beenden',
      endLabel: (device) => `Sitzung (${device}) beenden`,
      endOthers: 'Alle anderen Sitzungen beenden',
      ended: 'Sitzung beendet.',
      othersEnded: (count) => (count === 1 ? '1 andere Sitzung beendet.' : `${count} andere Sitzungen beendet.`),
      reauth: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um eine Sitzung zu beenden.',
      impersonation: 'Support-Zugriff: Jemand verwendet die App in Ihrem Namen',
      endImpersonation: 'Support-Zugriff beenden',
    },
  },
  impersonation: {
    label: 'Handeln als anderer Benutzer',
    actingAs: (user, until) => `Sie handeln als ${user}${until ? ` bis ${until} Uhr` : ''}.`,
    end: 'Beenden',
    failed: 'Das konnte nicht beendet werden. Bitte versuchen Sie es erneut.',
  },
  addPassword: {
    heading: 'Passwort hinzufügen',
    lead: 'Danach können Sie sich auch mit Ihrer E-Mail-Adresse und diesem Passwort anmelden.',
  },
  appManage: {
    heading: 'Authentifizierungs-App',
    lead: 'Ihre App zeigt Ihnen bei der Anmeldung einen Code. Haben Sie sie nicht zur Hand, funktioniert stattdessen ein Wiederherstellungscode.',
    actions: { codes: 'Neue Wiederherstellungscodes', replace: 'Neue App einrichten', remove: 'App entfernen' },
    confirmLead: {
      codes: 'Geben Sie einen Code aus Ihrer App ein. Ihre bisherigen Wiederherstellungscodes funktionieren danach nicht mehr.',
      replace: 'Geben Sie einen Code aus Ihrer bisherigen App ein. Die neue ersetzt sie.',
      remove: 'Geben Sie einen Code aus Ihrer App ein, um sie zu entfernen.',
    },
  },
  changePassword: {
    heading: 'Passwort ändern',
    lead: 'Hier bleiben Sie angemeldet. Überall sonst werden Sie abgemeldet.',
    current: 'Aktuelles Passwort',
    submit: 'Passwort ändern',
    wrongCurrent: 'Das aktuelle Passwort ist falsch.',
  },
  changeEmail: {
    heading: 'E-Mail-Adresse ändern',
    lead: 'Wir senden einen Link und einen Bestätigungscode an die neue Adresse. Ihre Adresse ändert sich, sobald Sie einen davon verwenden, und Ihre bisherige Adresse erhält einen Hinweis.',
    newEmail: 'Neue E-Mail-Adresse',
    send: 'Bestätigung senden',
    codeLead: { before: 'Wir haben eine E-Mail an ', after: ' gesendet. Geben Sie den 6-stelligen Bestätigungscode daraus ein oder öffnen Sie den Link darin.' },
    confirm: 'Adresse ändern',
    tooSoon: 'Wir haben Ihnen vor weniger als einer Minute eine E-Mail gesendet. Bitte warten Sie eine Minute und versuchen Sie es dann erneut.',
    reauth: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um Ihre E-Mail-Adresse zu ändern.',
    changed: (email) => `Ihre E-Mail-Adresse ist jetzt ${email}.`,
    changedSignIn: (email) => `Ihre E-Mail-Adresse ist jetzt ${email}. Melden Sie sich damit an.`,
  },
  apiKeysView: {
    heading: 'API-Schlüssel',
    lead: 'Ein Programm, das für Sie eine API aufruft, z. B. ein Skript, sendet einen Ihrer API-Schlüssel. Es darf, was Sie dem Schlüssel erlaubt haben, solange Sie es selbst dürfen.',
    empty: 'Sie haben keine API-Schlüssel.',
    lastUsed: (date) => `Zuletzt verwendet am ${date}`,
    neverUsed: 'Noch nicht verwendet',
    expires: (date) => `Läuft am ${date} ab`,
    expired: (date) => `Am ${date} abgelaufen`,
    noExpiry: 'Läuft nie ab',
    revoke: 'Widerrufen',
    revokeLabel: (name) => `${name} widerrufen`,
    create: 'API-Schlüssel erstellen',
    revoked: 'Widerrufen.',
    done: 'Fertig',
    loading: 'Wird geladen …',
  },
  apiKeyCreate: {
    heading: 'API-Schlüssel erstellen',
    name: 'Name',
    nameHint: 'Wofür er ist, z. B. „Deploy-Skript“.',
    scopes: 'Was er darf',
    noScopes: 'Es gibt nichts, was Sie einem API-Schlüssel erlauben können.',
    expires: 'Läuft ab',
    never: 'Nie',
    inDays: (days) => (days === 365 ? 'In einem Jahr' : `In ${days} Tagen`),
    create: 'Schlüssel erstellen',
    reauth: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um einen API-Schlüssel zu erstellen.',
  },
  deviceView: {
    heading: 'Ein Gerät anmelden',
    lead: 'Geben Sie den Code ein, den das Gerät anzeigt, z. B. Ihr Fernseher oder ein Kommandozeilen-Werkzeug, damit es sich als Sie anmelden kann.',
    code: 'Code',
    codeHint: 'Acht Buchstaben, z. B. BCDF-GHJK.',
    continue: 'Weiter',
    approveLead: (name) => `${name} möchte sich als Sie anmelden.`,
    codeShown: (code) => `Das Gerät zeigt den Code ${code}.`,
    warning: 'Erlauben Sie es nur, wenn Sie dies auf einem eigenen Gerät gestartet haben und der Code der angezeigte ist.',
    approve: 'Erlauben',
    deny: 'Ablehnen',
    approved: 'Das Gerät ist angemeldet. Sie können dieses Fenster schließen.',
    denied: 'Das Gerät wurde abgelehnt. Sie können dieses Fenster schließen.',
    done: 'Fertig',
  },
  consentView: {
    heading: 'Eine App verbinden',
    lead: (name, host) => `${name} (${host}) möchte:`,
    warning: 'Erlauben Sie es nur, wenn Sie diese App gerade selbst verbunden haben. Sie handelt dann in Ihrem Namen, bis Sie sie trennen.',
    allow: 'Erlauben',
    deny: 'Abbrechen',
    returning: (name) => `Zurück zu ${name} …`,
    reauth: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um diese App zu verbinden.',
  },
  apiKeyCreated: {
    heading: 'Ihr neuer API-Schlüssel',
    lead: 'Kopieren Sie ihn jetzt: Er wird nur dieses eine Mal angezeigt. Bewahren Sie ihn so sicher auf wie ein Passwort.',
    copy: 'Kopieren',
    copied: 'Kopiert.',
    copyByHand: 'Er konnte hier nicht kopiert werden: Kopieren Sie den markierten Schlüssel selbst.',
    done: 'Fertig',
  },
  adminView: {
    heading: 'Anmeldeanbieter',
    lead: 'Die Anbieter, mit denen sich Nutzer anmelden, neben E-Mail, Passkeys und der Authentifizierungs-App. Ein neuer ist aus, bis Sie ihn einschalten.',
    empty: 'Noch keine Anbieter.',
    loading: 'Wird geladen…',
    add: 'Anbieter hinzufügen',
    on: (policy) => `An, ${policy}`,
    off: 'Aus',
    policies: { none: 'kein zweiter Faktor', optional: 'zweiter Faktor optional', required: 'zweiter Faktor erforderlich' },
    kinds: { google: 'Google', github: 'GitHub', microsoft: 'Microsoft', apple: 'Apple', facebook: 'Facebook', x: 'X', gitlab: 'GitLab', linkedin: 'LinkedIn', slack: 'Slack', oidc: 'OpenID Connect', connection: 'Unternehmensverbindung' },
    chooseKind: 'Welche Art von Anbieter?',
    kindHints: {
      google: 'One Tap, und mit Client-Secret die Anmeldung per Weiterleitung',
      github: 'Über eine OAuth App',
      microsoft: 'Private Konten und Geschäftskonten von Microsoft Entra ID',
      apple: 'Mit Apple anmelden, im Web und in iOS-Apps',
      facebook: 'Über eine Meta-App mit Facebook Login',
      x: 'Über eine X-App mit OAuth 2.0',
      gitlab: 'GitLab.com oder Ihre eigene GitLab-Instanz',
      linkedin: 'Sign In with LinkedIn using OpenID Connect',
      slack: 'Mit Slack anmelden, für die Mitglieder Ihres Workspace',
      oidc: 'Keycloak, Okta, Auth0, der Ihres Unternehmens…',
      connection: 'Die eigene Anmeldung eines Kunden (Okta, Entra ID, …) für dessen E-Mail-Domains',
    },
    domains: 'E-Mail-Domains',
    domainsHint: 'Was nach dem „@“ steht, durch Leerzeichen getrennt, z. B. „acme.com acme.de“. Nur Adressen darin melden sich an; Subdomains nur, wenn sie aufgeführt sind. Stellen Sie sicher, dass sie dem Unternehmen gehören.',
    signUp: 'Neue Nutzer erhalten ein Konto',
    signUpHint: 'Bei ihrer ersten Anmeldung. Aus: Nur wer schon ein Konto hat, kann sich anmelden.',
    connectionNameHint: 'Erscheint in der Liste der Anmeldemethoden der Nutzer.',
    startUrl: 'Startlink',
    startUrlHint: 'Meldet direkt über diese Verbindung an, z. B. über eine Kachel im Portal des Unternehmens.',
    teamId: 'Team-ID',
    teamIdHint: 'Des Apple-Entwicklerkontos: 10 Buchstaben und Ziffern, oben rechts im Entwicklerportal.',
    keyId: 'Schlüssel-ID',
    keyIdHint: 'Des Schlüssels für „Mit Apple anmelden“ (Certificates, Identifiers & Profiles → Keys).',
    appleKey: 'Privater Schlüssel',
    appleKeyHint: 'Der Text der .p8-Datei, die Apple für den Schlüssel ausgegeben hat, von „-----BEGIN PRIVATE KEY-----“ bis „-----END PRIVATE KEY-----“.',
    bundleIds: 'App-IDs',
    bundleIdsHint: 'Die Bundle-Identifier der iOS- und macOS-Apps, die sich nativ anmelden, durch Leerzeichen getrennt, z. B. „com.example.app“. Die Client-ID oben ist die Services-ID der Web-Anmeldung.',
    addHeading: (kind) => `${kind} hinzufügen`,
    id: 'ID',
    idHint: 'Kleinbuchstaben, Ziffern und Bindestriche, z. B. „gitlab“. Sie lässt sich später nicht ändern.',
    name: 'Name',
    nameHint: 'Die Schaltfläche lautet „Weiter mit“ diesem Namen.',
    issuer: 'Aussteller (Issuer)',
    issuerHint: 'Genau so, wie ihn das Discovery-Dokument des Anbieters nennt, z. B. „https://idp.example.com“. Er lässt sich später nicht ändern.',
    gitlabIssuerHint: 'https://gitlab.com oder die Adresse Ihrer eigenen Instanz, z. B. „https://gitlab.example.com“. Er lässt sich später nicht ändern.',
    clientId: 'Client-ID',
    clientSecret: 'Client-Secret',
    secretKept: 'Leer lassen, um das bisherige zu behalten.',
    googleSecret: 'Nur für die Anmeldung per Weiterleitung; ohne meldet Google mit One Tap an.',
    removeSecret: 'Client-Secret entfernen',
    scopes: 'Weitere Scopes',
    scopesHint: 'Durch Leerzeichen getrennt; openid, email und profile werden immer angefragt.',
    trustEmail: 'Seine Adressen sind bestätigt',
    trustEmailHint: 'Meldet auch mit Adressen an, die er nicht als bestätigt kennzeichnet. Nur für einen Anbieter, dessen Betreiber die Adressen prüft, z. B. den Ihres Unternehmens.',
    tenant: 'Konten',
    tenants: {
      common: 'Geschäfts-, Schul- und private Konten',
      organizations: 'Geschäfts- und Schulkonten',
      consumers: 'Nur private Konten',
      single: 'Die Konten einer Organisation',
    },
    choose: 'Bitte wählen…',
    tenantId: 'Mandanten-ID',
    tenantIdHint: 'Die Verzeichnis-ID (Mandanten-ID) der Organisation, eine GUID aus der Übersicht der App-Registrierung.',
    callbackUrl: 'Callback-URL',
    callbackHint: 'Tragen Sie sie beim Anbieter als Weiterleitungs-URI ein.',
    copy: 'Kopieren',
    copied: 'Kopiert.',
    copyByHand: 'Sie konnte hier nicht kopiert werden: Kopieren Sie die markierte URL selbst.',
    switchOn: 'Als Anmeldemethode an',
    secondFactor: 'Zweiter Faktor',
    save: 'Speichern',
    remove: 'Entfernen',
    added: 'Hinzugefügt.',
    saved: 'Gespeichert.',
    removed: 'Entfernt.',
    done: 'Fertig',
    removeHeading: (name) => `${name} entfernen?`,
    removeLead: (withIssuer) => `Die Konten seiner Nutzer bleiben: Fügen Sie ihn${withIssuer ? ' mit demselben Aussteller' : ''} wieder hinzu, können sie sich wieder anmelden.`,
    stranded: (count) =>
      count === 0
        ? 'Alle, die sich damit anmelden, haben noch einen anderen Weg.'
        : `${count === 1 ? '1 Nutzer meldet' : `${count} Nutzer melden`} sich nur damit an und ${count === 1 ? 'kann' : 'können'} sich nicht anmelden, bis er wieder da ist oder ein Admin ${count === 1 ? 'seine' : 'ihre'} Anmeldung zurücksetzt.`,
    reauth: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um die Anbieter zu ändern.',
  },
  signInAgain: 'Erneut anmelden',

  otherMethod: (how, instead) => `Diese E-Mail-Adresse meldet sich mit ${how} an. Verwenden Sie das ${instead ? `statt ${instead}` : 'stattdessen'}.`,
  orList: ' oder ',

  errors: {
    network: 'Der Anmeldedienst ist nicht erreichbar. Bitte prüfen Sie Ihre Internetverbindung und versuchen Sie es erneut.',
    verification_failed: 'Die Anmeldung konnte nicht überprüft werden. Bitte versuchen Sie es erneut.',
    email_unverified: 'Die E-Mail-Adresse dieses Kontos ist nicht bestätigt.',
    cancelled: 'Die Anmeldung wurde abgebrochen.',
    not_initialized: 'Die Anmeldung ist auf dieser Seite nicht eingerichtet.',
    invalid_credentials: 'E-Mail-Adresse oder Passwort ist falsch, oder es gibt kein Konto für diese Adresse.',
    invalid_email: 'Bitte geben Sie eine gültige E-Mail-Adresse ein.',
    link_invalid: 'Dieser Link ist ungültig oder abgelaufen. Bitte fordern Sie eine neue E-Mail an.',
    code_invalid: 'Der Bestätigungscode ist falsch oder abgelaufen.',
    codes_locked: 'Zu viele falsche Bestätigungscodes. Bitte fordern Sie eine neue E-Mail an und öffnen Sie den Link darin.',
    method_disabled: 'Diese Anmeldeart ist derzeit abgeschaltet.',
    no_session: 'Sie sind nicht angemeldet. Bitte melden Sie sich zuerst an.',
    setup_expired: 'Die Einrichtung hat zu lange gedauert. Bitte beginnen Sie neu.',
    challenge_expired: 'Die Anmeldung hat zu lange gedauert. Bitte melden Sie sich erneut an.',
    required_by_policy: 'Für die Anmeldung ist ein zweiter Faktor erforderlich, daher kann er nicht entfernt werden.',
    code_required: 'Bitte geben Sie einen Code aus Ihrer Authentifizierungs-App ein.',
    no_authenticator: 'Es ist keine Authentifizierungs-App eingerichtet.',
    only_method: 'Dies ist Ihre einzige Anmeldemethode, daher kann sie nicht entfernt werden. Fügen Sie zuerst eine weitere hinzu.',
    passkey_unknown: 'Dieser Passkey ist hier nicht mehr registriert. Melden Sie sich auf andere Weise an.',
    passkey_unsupported: 'Dieser Browser unterstützt keine Passkeys.',
    reauth_required: 'Melden Sie sich zu Ihrer Sicherheit erneut an, um Ihre Anmeldemethoden zu ändern.',
    account_taken: 'Mit diesem Konto meldet sich ein anderer Benutzer an. Verwenden Sie ein anderes.',
    already_added: 'Sie haben dies bereits hinzugefügt.',
    method_not_found: 'Diese Anmeldemethode ist bereits entfernt.',
    forbidden_origin: 'Auf dieser Seite können keine Passkeys verwendet werden.',
    forbidden: 'Das dürfen nur Admins.',
    provider_exists: 'Es gibt schon einen Anbieter mit dieser ID.',
    provider_not_found: 'Diesen Anbieter gibt es nicht mehr: Vielleicht hat ihn ein anderer Admin entfernt.',
    other_method: 'Diese E-Mail-Adresse meldet sich auf andere Weise an. Verwenden Sie diese stattdessen.',
    sso_domain_mismatch: 'Die E-Mail-Adresse Ihres Unternehmenskontos gehört nicht zur Domain Ihres Unternehmens und kann sich hier nicht anmelden.',
    sso_account_unconfirmed: 'Es gibt ein Konto mit Ihrer E-Mail-Adresse, die nie bestätigt wurde. Bestätigen Sie zuerst die Adresse und verwenden Sie dann die Anmeldung Ihres Unternehmens.',
    sso_sign_up_disabled: 'Für Ihre E-Mail-Adresse gibt es noch kein Konto. Bitte wenden Sie sich an Ihren Administrator.',
    invalid_phone: 'Bitte geben Sie eine gültige Mobilnummer mit Ländervorwahl ein, z. B. +41 79 123 45 67.',
    no_phone: 'Es ist keine Mobilnummer eingerichtet.',
    too_soon: 'Wir haben vor weniger als einer Minute einen Code gesendet. Geben Sie diesen ein, oder warten Sie eine Minute auf einen neuen.',
    scope_not_allowed: 'Ein API-Schlüssel kann nur, was Sie selbst dürfen.',
    too_many_api_keys: 'Sie haben so viele API-Schlüssel, wie möglich sind. Widerrufen Sie zuerst einen.',
    device_code_invalid: 'Dieser Code ist unbekannt, abgelaufen oder wurde schon verwendet. Prüfen Sie ihn auf dem Gerät.',
    api_key_not_found: 'Dieser API-Schlüssel ist bereits entfernt.',
    session_not_found: 'Diese Sitzung ist bereits beendet.',
    email_taken: 'Ein anderes Konto hat diese E-Mail-Adresse.',
    same_email: 'Das ist bereits Ihre E-Mail-Adresse.',
    consent_not_found: 'Diese Anfrage ist unbekannt, abgelaufen oder wurde schon beantwortet. Starten Sie sie in der App, die gefragt hat, neu.',
    connection_not_found: 'Diese Verbindung ist bereits getrennt.',
    not_while_impersonating: 'Das lässt sich nicht ändern, während Sie als ein anderer Benutzer handeln. Beenden Sie das zuerst.',
    invalid_scopes: 'Etwas, was dieser Schlüssel dürfen soll, gibt es nicht mehr. Bitte versuchen Sie es erneut.',
  },
  errorFallback: 'Die Anmeldung ist derzeit nicht möglich.',
  confirmEmailFirst:
    'Bitte bestätigen Sie zuerst Ihre E-Mail-Adresse: Öffnen Sie den Link in der E-Mail, die wir Ihnen gesendet haben.',
  resetCodesLocked: 'Zu viele falsche Bestätigungscodes. Bitte öffnen Sie den Link in der E-Mail, um ein neues Passwort zu wählen.',
  signUpUnavailable:
    'Derzeit kann kein Konto mit E-Mail-Adresse und Passwort erstellt werden. Bitte versuchen Sie es später erneut.',
  emailsUnavailable: 'Derzeit können keine E-Mails gesendet werden. Bitte versuchen Sie es später erneut.',
  smsUnavailable: 'Derzeit können keine SMS gesendet werden. Bitte versuchen Sie es später erneut.',
  weakPassword: (_serverMessage, rule) =>
    rule?.minLength
      ? `Das Passwort muss mindestens ${rule.minLength} Zeichen lang sein.`
      : rule?.minScore
        ? 'Dieses Passwort ist zu leicht zu erraten. Fügen Sie ein, zwei Wörter hinzu oder wählen Sie weniger gebräuchliche.'
        : 'Dieses Passwort ist nicht zulässig. Bitte wählen Sie ein anderes.',
  tooManyAttempts: () => 'Zu viele Versuche. Bitte warten Sie einen Moment und versuchen Sie es erneut.',
};

/**
 * The texts that `emailTexts: 'code-only'` replaces: the confirmation and e-mail sign-in e-mails carry only the
 * code, so none of these mentions a link. The password reset's texts stay, as its e-mail keeps the link.
 */
interface CodeOnlyTexts {
  inboxLead: Strings['inboxLead'];
  signInInboxLead: Strings['signInInboxLead'];
  addressLead: Strings['addressStep']['lead'];
  emailLink: Strings['emailLink'];
  confirmEmailFirst: string;
  /** The e-mail sign-in method: its button, its name in a sentence, its row and its button in the user's methods. */
  method: Strings['methods']['email-link'];
  methodName: string;
  methodLabel: string;
  /** `codes_locked`: without a link to unlock them, the codes work again after a while (the server's lock grows from an hour to a day). */
  codesLocked: string;
  /** Changing the address: the e-mail to the new one carries only the code. */
  changeEmailLead: string;
  changeEmailCodeLead: Strings['changeEmail']['codeLead'];
}

export const codeOnlyEn: CodeOnlyTexts = {
  inboxLead: { before: 'We sent an email to ', after: '. Enter the 6-digit code from the email.' },
  signInInboxLead: { before: 'We sent an email to ', after: '. Enter the 6-digit code from the email to sign in.' },
  addressLead: (name) => `${name} didn’t tell us your email address. Enter it, and we’ll send you a code to confirm it.`,
  emailLink: {
    heading: 'Sign in with an email code',
    lead: 'We’ll email you a code to sign in. New here? The code creates your account.',
    codeHint: 'Keep this window open: you enter the code here.',
    send: 'Send code',
  },
  confirmEmailFirst: 'Please confirm your email address first: enter the code from the email we sent you.',
  method: { label: 'Email code', description: 'Passwordless sign-in with a code by email' },
  methodName: 'an email code',
  methodLabel: 'Email code',
  codesLocked: 'Too many wrong codes. For your security, codes are paused for a while. Please ask for a new email later.',
  changeEmailLead: 'We’ll send a code to the new address. Your address changes once you enter it, and we’ll let your current address know.',
  changeEmailCodeLead: { before: 'We sent an email to ', after: '. Enter the 6-digit code from it.' },
};

export const codeOnlyDe: CodeOnlyTexts = {
  inboxLead: { before: 'Wir haben eine E-Mail an ', after: ' gesendet. Geben Sie den 6-stelligen Bestätigungscode aus der E-Mail ein.' },
  signInInboxLead: {
    before: 'Wir haben eine E-Mail an ',
    after: ' gesendet. Geben Sie den 6-stelligen Bestätigungscode aus der E-Mail ein, um sich anzumelden.',
  },
  addressLead: (name) => `${name} hat uns Ihre E-Mail-Adresse nicht mitgeteilt. Geben Sie sie ein, und wir senden Ihnen einen Code, um sie zu bestätigen.`,
  emailLink: {
    heading: 'Mit E-Mail-Code anmelden',
    lead: 'Wir senden Ihnen einen Code zum Anmelden per E-Mail. Neu hier? Der Code erstellt Ihr Konto.',
    codeHint: 'Lassen Sie dieses Fenster geöffnet: Sie geben den Code hier ein.',
    send: 'Code senden',
  },
  confirmEmailFirst: 'Bitte bestätigen Sie zuerst Ihre E-Mail-Adresse: Geben Sie den Bestätigungscode aus der E-Mail ein, die wir Ihnen gesendet haben.',
  method: { label: 'E-Mail-Code', description: 'Ohne Passwort mit einem Code per E-Mail anmelden' },
  methodName: 'einem E-Mail-Code',
  methodLabel: 'E-Mail-Code',
  codesLocked:
    'Zu viele falsche Bestätigungscodes. Zu Ihrer Sicherheit sind Codes für eine Weile gesperrt. Bitte fordern Sie später eine neue E-Mail an.',
  changeEmailLead: 'Wir senden einen Bestätigungscode an die neue Adresse. Ihre Adresse ändert sich, sobald Sie ihn eingeben, und Ihre bisherige Adresse erhält einen Hinweis.',
  changeEmailCodeLead: { before: 'Wir haben eine E-Mail an ', after: ' gesendet. Geben Sie den 6-stelligen Bestätigungscode daraus ein.' },
};

function withCodeOnly(s: Strings, c: CodeOnlyTexts): Strings {
  return {
    ...s,
    inboxLead: c.inboxLead,
    signInInboxLead: c.signInInboxLead,
    addressStep: { ...s.addressStep, lead: c.addressLead },
    emailLink: c.emailLink,
    confirmEmailFirst: c.confirmEmailFirst,
    methods: { ...s.methods, 'email-link': c.method },
    methodNames: { ...s.methodNames, 'email-link': c.methodName },
    methodsView: { ...s.methodsView, labels: { ...s.methodsView.labels, 'email-link': c.methodLabel } },
    errors: { ...s.errors, codes_locked: c.codesLocked },
    changeEmail: { ...s.changeEmail, lead: c.changeEmailLead, codeLead: c.changeEmailCodeLead },
  };
}

const tables: Record<EmailTexts, { en: Strings; de: Strings }> = {
  'link-and-code': { en, de },
  'code-only': { en: withCodeOnly(en, codeOnlyEn), de: withCodeOnly(de, codeOnlyDe) },
};

/** The dialog's texts in the language of `locale` (`languageOf`), for e-mails as `emailTexts` describes them. */
export function stringsFor(locale: string | undefined, emailTexts: EmailTexts = 'link-and-code'): Strings {
  return tables[emailTexts][languageOf(locale)];
}

import { beforeAll, describe, expect, it, vi } from 'vitest';
import html from '../index.html?raw';

interface DemoUser {
  id: string;
  name: string;
  email: string;
  picture: string;
  claims?: Record<string, unknown>;
  actor?: { id: string; expiresAt: number };
}

const ada = {
  id: 'usr_1',
  name: 'Ada Lovelace',
  email: 'ada@example.com',
  picture: 'https://example.com/ada.png',
  claims: { roles: ['admin'] },
} satisfies DemoUser;
const grace: DemoUser = { id: 'usr_grace', name: 'Grace Hopper', email: 'grace@example.com', picture: 'https://example.com/grace.png' };
let sessionUser: DemoUser | null = null;
/** Who the next Google sign-in signs in as. */
let signInAs: DemoUser = ada;
/** A method as the admin API answers it. */
const method = (enabled: boolean, allowAsSignInMethod = enabled, secondFactor = 'none', configured = true) => ({ configured, enabled, allowAsSignInMethod, secondFactor });
/** The settings as the fake server has them; an OpenID Connect provider's id is a method too. */
let settings: Record<'google' | 'github' | 'password' | 'authenticator' | 'email-link' | 'passkey' | 'sms', ReturnType<typeof method>> & Record<string, ReturnType<typeof method>> = {
  google: method(true),
  github: method(true),
  password: method(false, false, 'optional'),
  authenticator: method(false),
  'email-link': method(true),
  passkey: method(false),
  sms: method(true, false),
};
/** When set, the fake server answers settings/get only once it resolves. */
let holdSettings: Promise<void> | undefined;
/** The same for claims/get and authenticator/remove: late responses, after the user changed. */
let holdClaims: Promise<void> | undefined;
let holdRemove: Promise<void> | undefined;
/** Whether the signed-in user has the authenticator app, and their phone number for SMS codes (masked), if any. */
let authenticator = false;
let phone: string | null = null;

const $ = <T extends HTMLElement = HTMLElement>(selector: string) => document.querySelector<T>(selector)!;
// The API explorer: a row per method, opened to its parameters, the request and the response.
const row = (id: string) => $<HTMLLIElement>(`.api-method[data-call="${id}"]`);
const detail = (id: string) => row(id).querySelector<HTMLElement>('.api-detail')!;
/** Opens a row (a click on an open row would close it). */
const open = (id: string) => {
  if (detail(id).hidden) row(id).querySelector<HTMLButtonElement>('.api-row')!.click();
};
const execute = (id: string) => row(id).querySelector<HTMLButtonElement>('.api-execute')!;
const request = (id: string) => row(id).querySelector('.api-request')!.textContent;
const response = (id: string) => row(id).querySelector('.api-response')!.textContent;
const param = (id: string, name: string) => row(id).querySelector<HTMLInputElement>(`[data-param="${name}"]`)!;
/** Sets a field as a user would: the page keeps the request box in step through the input event. */
const type = (field: HTMLInputElement | HTMLTextAreaElement, value: string) => {
  field.value = value;
  field.dispatchEvent(new Event('input', { bubbles: true }));
};
const changed = (field: HTMLElement) => field.dispatchEvent(new Event('change', { bubbles: true }));

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

// A minimal madAuth server and Google Identity Services.
vi.stubGlobal(
  'fetch',
  vi.fn(async (input: string, init: RequestInit = {}) => {
    const body = () => JSON.parse(String(init.body)) as Record<string, any>;
    switch (`${init.method ?? 'GET'} ${new URL(input).pathname}`) {
      case 'GET /auth/config':
        return json({
          google: { clientId: 'cid.apps.googleusercontent.com', codeFlow: false, secondFactor: 'none' },
          github: { secondFactor: 'none' },
          password: { minLength: 8, secondFactor: 'optional' },
          authenticator: { signIn: false, signUp: false },
          email: { verification: true },
          emailLink: { secondFactor: 'none' },
          sms: true,
        });
      case 'GET /auth/sms/status':
        return sessionUser ? json({ enabled: !!phone, phone }) : json({ error: 'no_session' }, 401);
      case 'POST /auth/sms/send':
        if (!sessionUser) return json({ error: 'no_session' }, 401);
        return phone ? json({ phone }, 202) : json({ error: 'no_phone', message: 'none' }, 400);
      case 'POST /auth/sms/remove':
        if (body().code !== '123456') return json({ error: 'code_invalid', message: 'wrong' }, 401);
        phone = null;
        return json({});
      case 'GET /auth/session':
        return sessionUser ? json({ user: sessionUser }) : json({ error: 'no_session' }, 401);
      case 'GET /auth/methods':
        return sessionUser
          ? json({ methods: [{ id: 'acc_google', method: 'google', signIn: true, removable: false, createdAt: 1, email: sessionUser.email }] })
          : json({ error: 'no_session' }, 401);
      case 'GET /auth/authenticator/status':
        return sessionUser ? json({ enabled: authenticator, recoveryCodesLeft: authenticator ? 10 : 0 }) : json({ error: 'no_session' }, 401);
      case 'POST /auth/authenticator/remove':
        await holdRemove;
        if (body().code !== '123456') return json({ error: 'code_invalid', message: 'wrong' }, 401);
        authenticator = false;
        return json({});
      case 'POST /auth/providers/google/nonce':
        return json({ nonce: 'n' });
      case 'POST /auth/providers/google/verify':
        sessionUser = signInAs;
        return json({ user: signInAs });
      case 'POST /auth/logout':
        sessionUser = null;
        return new Response(null, { status: 204 });
      case 'POST /auth/account/delete':
        sessionUser = null;
        return new Response(null, { status: 204 });
      case 'POST /auth/impersonation/start':
        sessionUser = { ...grace, actor: { id: ada.id, expiresAt: Date.now() + 60_000 } };
        return json({ user: sessionUser, notified: true });
      case 'POST /auth/impersonation/end':
        sessionUser = ada;
        return json({ user: ada });
      case 'POST /auth/admin/claims/get':
        await holdClaims;
        return json({ email: body().email, userId: ada.id, claims: ada.claims });
      case 'POST /auth/admin/claims/set':
        return json({ email: body().email, userId: ada.id, claims: body().claims });
      case 'POST /auth/admin/sign-in/reset': {
        // The user's sessions end: the admin's own, when they reset themselves.
        const email = String(body().email).toLowerCase();
        if (email === sessionUser?.email) sessionUser = null;
        return json({ email, userId: email === ada.email ? ada.id : 'usr_2' });
      }
      case 'POST /auth/admin/providers/list': {
        const roles = (sessionUser?.claims as { roles?: string[] } | undefined)?.roles ?? [];
        if (!roles.includes('admin')) return json({ error: 'forbidden', message: 'Only admins can do this.' }, 403);
        return json({ providers: [], callbackBase: 'https://auth.example.com/auth/providers/' });
      }
      case 'POST /auth/admin/settings/get':
        await holdSettings;
        return json({ methods: settings });
      case 'POST /auth/admin/settings/set': {
        // The list replaces what was on: a method that is not in it is off.
        const { methods } = body() as { methods: Record<string, { allowAsSignInMethod: boolean; secondFactor: string } | undefined> };
        if (!['google', 'github', 'password', 'authenticator', 'email-link'].some((id) => methods[id]?.allowAsSignInMethod)) {
          return json({ error: 'invalid_settings', message: 'At least one sign-in method must stay on.' }, 400);
        }
        const of = (id: string) => method(!!methods[id], !!methods[id]?.allowAsSignInMethod, methods[id]?.secondFactor ?? 'none');
        const providers = Object.keys(settings).filter((id) => !['google', 'github', 'password', 'authenticator', 'email-link', 'passkey', 'sms'].includes(id));
        settings = {
          ...Object.fromEntries(providers.map((id) => [id, of(id)])),
          google: of('google'),
          github: of('github'),
          password: of('password'),
          authenticator: of('authenticator'),
          'email-link': of('email-link'),
          passkey: of('passkey'),
          sms: of('sms'),
        };
        return json({ methods: settings });
      }
    }
    return json({}, 404);
  }),
);
// The page asks before deleting the account.
vi.stubGlobal('confirm', vi.fn(() => true));
// Records what the page does with Google Identity Services. (Plain counters: Vitest clears mock calls between tests.)
const gis = { prompts: 0, buttons: 0, callback: undefined as ((response: { credential: string }) => void) | undefined };
(window as { google?: unknown }).google = {
  accounts: {
    id: {
      initialize: (config: { callback?: (response: { credential: string }) => void }) => (gis.callback = config.callback),
      prompt: () => gis.prompts++,
      renderButton: () => gis.buttons++,
      disableAutoSelect: () => {},
      cancel: () => {},
      revoke: () => {},
    },
  },
};

beforeAll(async () => {
  // Render the demo page's markup (without loading its script and stylesheet), then run main.ts.
  const template = document.createElement('template');
  template.innerHTML = html;
  template.content.querySelectorAll('script, link').forEach((el) => el.remove());
  document.body.replaceChildren(template.content);
  await import('./main.js');
});

describe('demo page', () => {
  it('shows only a sign-in button while signed out, besides the info buttons', () => {
    const buttons = [...document.querySelectorAll<HTMLButtonElement>('main button:not(.info)')].filter((b) => !b.closest('[hidden]'));
    expect(buttons).toHaveLength(1);
    expect(buttons[0].textContent).toBe('Sign in');
  });

  it('marks the in-browser flow (One Tap / FedCM) as the current demo and links to the redirect demo', () => {
    const links = [...document.querySelectorAll<HTMLAnchorElement>('#flow a')];
    expect(links.map((a) => a.dataset.flow)).toEqual(['fedcm', 'redirect']);
    expect(links[0].getAttribute('aria-current')).toBe('page');
    expect(links[1].getAttribute('aria-current')).toBeNull();
    expect(new URL(links[1].href).search).toBe('?google=redirect');
    expect($('#flow-note').hidden).toBe(true);
    // The explanation of the two flows is behind the info button, with the current flow marked.
    expect($('#flow-info').hidden).toBe(true);
    const info = $<HTMLButtonElement>('.google-flow .info');
    info.click();
    expect($('#flow-info').hidden).toBe(false);
    expect(info.getAttribute('aria-expanded')).toBe('true');
    expect($('.flow-description[data-flow="fedcm"]').getAttribute('aria-current')).toBe('true');
    expect($('.flow-description[data-flow="fedcm"]').textContent).toContain('In the browser (current)');
    expect($('.flow-description[data-flow="redirect"]').getAttribute('aria-current')).toBeNull();
    expect($('.flow-description[data-flow="redirect"]').textContent).not.toContain('(current)');
    expect($('#flow-info').textContent).toContain('new GoogleFedcm()');
    info.click();
    expect($('#flow-info').hidden).toBe(true);
    expect(info.getAttribute('aria-expanded')).toBe('false');
  });

  it('prompts Google One Tap on load', async () => {
    await expect.poll(() => gis.prompts).toBe(1);
  });

  it('opens the login dialog with the Google button when the sign-in button is clicked', async () => {
    $<HTMLButtonElement>('#sign-in').click();

    const login = await vi.waitFor(() => {
      const element = document.querySelector('madauth-login');
      if (!element) throw new Error('the dialog was not created');
      return element;
    });
    await expect.poll(() => login.shadowRoot!.querySelector('dialog')!.open).toBe(true);
    await expect.poll(() => gis.buttons).toBe(1);
  });

  it('shows the user, their claims and the API after signing in with Google, and the sign-in button after signing out', async () => {
    gis.callback!({ credential: 'token' });

    await expect.poll(() => $('#account').hidden).toBe(false);
    expect($('#sign-in').hidden).toBe(true);
    expect($('#user-name').textContent).toBe('Ada Lovelace');
    expect($('#user-email').textContent).toBe('ada@example.com');
    expect($<HTMLImageElement>('#avatar').src).toBe(ada.picture);
    expect($('#claims').textContent).toBe(JSON.stringify(ada.claims, null, 2));
    // The claims explanation is behind its info button.
    expect($('#claims-info').hidden).toBe(true);
    $<HTMLButtonElement>('.claims .info').click();
    expect($('#claims-info').hidden).toBe(false);
    expect($('#claims-info').textContent).toContain('session token');
    expect($('#claims-info').textContent).toContain('admin');
    expect($('#api').hidden).toBe(false);
    // The admin fields start with the signed-in user's own address, and an admin's checkboxes with the
    // server's settings; only then can they be sent back.
    expect(param('getClaims', 'email').value).toBe('ada@example.com');
    expect(param('setClaims', 'email').value).toBe('ada@example.com');
    expect($('#admin-note').hidden).toBe(true);
    await expect.poll(() => execute('setSettings').disabled).toBe(false);
    expect($('#settings-unloaded').hidden).toBe(true);
    expect($<HTMLInputElement>('#method-google').checked).toBe(true);
    expect($<HTMLInputElement>('#method-password').checked).toBe(false);
    expect($<HTMLSelectElement>('#policy-password').value).toBe('optional');
    expect($<HTMLInputElement>('#method-authenticator').checked).toBe(false);
    // The authenticator app: not set up yet, so only the setup is offered.
    await expect.poll(() => $('#authenticator-status').textContent).toBe('Not set up.');
    expect($('[data-call="setUpAuthenticator"]').hidden).toBe(false);
    expect($('[data-call="removeAuthenticator"]').hidden).toBe(true);
    expect($('.authenticator .code-field').hidden).toBe(true);
    expect($('#amr').textContent).toBe('');

    // A row opens to its request; executing it shows the response.
    expect(detail('getSession').hidden).toBe(true);
    open('getSession');
    expect(detail('getSession').hidden).toBe(false);
    expect(request('getSession')).toBe('Madauth.getSession()\n(no arguments)');
    execute('getSession').click();
    await expect.poll(() => response('getSession')).toContain('"isSuccess": true');
    type(param('getClaims', 'email'), 'someone@example.com');

    $<HTMLButtonElement>('#sign-out').click();

    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    expect($('#account').hidden).toBe(true);
    expect($('#api').hidden).toBe(true);
    // Nothing of the previous user stays for the next one: the rows are closed, the fields and responses empty.
    expect(param('getClaims', 'email').value).toBe('');
    expect(detail('getSession').hidden).toBe(true);
    expect(response('getSession')).toBe('');
    expect($('#authenticator-output').hidden).toBe(true);
    expect($('#output').textContent).toBe('');
    expect(execute('setSettings').disabled).toBe(true);
    expect($<HTMLInputElement>('#method-google').checked).toBe(false);
  });

  it('calls the session and admin API from the explorer: the request follows the parameters, the response is shown', async () => {
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);
    await expect.poll(() => execute('setSettings').disabled).toBe(false);

    open('getSettings');
    expect(request('getSettings')).toBe('Madauth.admin.getSettings()\n(no arguments)');
    execute('getSettings').click();
    await expect.poll(() => response('getSettings')).toContain('"enabled": false');
    expect($<HTMLInputElement>('#method-google').checked).toBe(true);
    expect($<HTMLInputElement>('#method-password').checked).toBe(false);

    // GitHub switched off is a valid setting: no note. Not configured, the admin is told what it needs.
    settings.github = method(false);
    execute('getSettings').click();
    await expect.poll(() => $<HTMLInputElement>('#method-github').checked).toBe(false);
    expect($('#github-note').hidden).toBe(true);
    settings.github = method(false, false, 'none', false);
    execute('getSettings').click();
    await expect.poll(() => $('#github-note').hidden).toBe(false);
    expect($<HTMLInputElement>('#method-github').disabled).toBe(true);
    settings.github = method(true);
    execute('getSettings').click();
    await expect.poll(() => $('#github-note').hidden).toBe(true);

    // The controls of setSettings are its parameters: the request changes with them, before anything is sent.
    open('setSettings');
    expect(request('setSettings')).not.toContain('"password"');
    $<HTMLInputElement>('#method-password').checked = true;
    changed($('#method-password'));
    $<HTMLSelectElement>('#policy-password').value = 'required';
    changed($('#policy-password'));
    $<HTMLInputElement>('#method-authenticator').checked = true;
    changed($('#method-authenticator'));
    $<HTMLInputElement>('#method-email-link').checked = false;
    changed($('#method-email-link'));
    const on = { allowAsSignInMethod: true, secondFactor: 'none' };
    const factor = { allowAsSignInMethod: false, secondFactor: 'none' };
    const sent = { methods: { google: on, github: on, password: { allowAsSignInMethod: true, secondFactor: 'required' }, authenticator: factor, sms: factor } };
    expect(request('setSettings')).toBe(`Madauth.admin.setSettings({ methods })\n${JSON.stringify(sent, null, 2)}`);
    execute('setSettings').click();
    await expect.poll(() => settings.password.enabled).toBe(true);
    expect(settings.password.secondFactor).toBe('required');
    expect(settings.authenticator.enabled).toBe(true);
    expect(settings['email-link'].enabled).toBe(false);
    const [, call] = [...vi.mocked(fetch).mock.calls].reverse().find(([url]: [unknown, RequestInit?]) => String(url).endsWith('/auth/admin/settings/set')) as [string, RequestInit];
    expect(JSON.parse(String(call.body))).toEqual(sent);
    await expect.poll(() => response('setSettings')).toContain('"secondFactor": "required"');
    expect(execute('setSettings').disabled).toBe(false);

    open('sessionReady');
    expect(request('sessionReady')).toBe('Madauth.sessionReady()\n(no arguments)');
    execute('sessionReady').click();
    await expect.poll(() => response('sessionReady')).toBe('true');

    open('setClaims');
    type(param('setClaims', 'claims'), '{ "plan": "pro" }');
    expect(request('setClaims')).toBe(`Madauth.admin.setClaims(email, claims)\n${JSON.stringify({ email: 'ada@example.com', claims: { plan: 'pro' } }, null, 2)}`);
    execute('setClaims').click();
    await expect.poll(() => response('setClaims')).toContain('"plan": "pro"');
    const [, init] = vi.mocked(fetch).mock.calls.at(-1) as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ email: 'ada@example.com', claims: { plan: 'pro' } });

    // Claims that are not JSON can't be sent: the request box says so, and Execute repeats it without a call.
    type(param('setClaims', 'claims'), 'not json');
    expect(request('setClaims')).toContain('must be JSON');
    const calls = vi.mocked(fetch).mock.calls.length;
    execute('setClaims').click();
    await expect.poll(() => response('setClaims')).toContain('must be JSON');
    expect(vi.mocked(fetch).mock.calls.length).toBe(calls);

    open('getClaims');
    expect(request('getClaims')).toBe(`Madauth.admin.getClaims(email)\n${JSON.stringify({ email: 'ada@example.com' }, null, 2)}`);
    execute('getClaims').click();
    await expect.poll(() => response('getClaims')).toContain('"userId": "usr_1"');

    // The two admin calls target the same address: typed into one, it is in the other as well.
    type(param('setClaims', 'claims'), '{ "plan": "pro" }');
    type(param('getClaims', 'email'), 'bob@example.com');
    expect(param('setClaims', 'email').value).toBe('bob@example.com');
    expect(request('setClaims')).toContain('"email": "bob@example.com"');
    type(param('setClaims', 'email'), 'ada@example.com');
    expect(param('getClaims', 'email').value).toBe('ada@example.com');
  });

  it('shows the authenticator app as set up, and removes it with a code', async () => {
    authenticator = true;
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    gis.callback!({ credential: 'token' });

    await expect.poll(() => $('#authenticator-status').textContent).toBe('Set up, 10 recovery codes left.');
    expect($('[data-call="removeAuthenticator"]').hidden).toBe(false);
    expect($('[data-call="newRecoveryCodes"]').hidden).toBe(false);
    expect($('.authenticator .code-field').hidden).toBe(false);
    // With the app, deleting the account takes a code: the open row says so right away.
    open('deleteAccount');
    expect($('[data-needs-authenticator]').hidden).toBe(false);
    expect(request('deleteAccount')).toContain('"code"');

    // Signing out forgets the app at once, before the next user's status arrives.
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    expect($('[data-needs-authenticator]').hidden).toBe(true);
    expect($('.authenticator .code-field').hidden).toBe(true);
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#authenticator-status').textContent).toBe('Set up, 10 recovery codes left.');

    $<HTMLInputElement>('#authenticator-code').value = '000000';
    $<HTMLButtonElement>('[data-call="removeAuthenticator"]').click();
    await expect.poll(() => $('#output').textContent).toContain('code_invalid');
    expect($('#authenticator-output').hidden).toBe(false);
    expect($('#authenticator-status').textContent).toBe('Set up, 10 recovery codes left.');
    // Deleting the account then takes a code as well: the parameter appears.
    expect($('[data-needs-authenticator]').hidden).toBe(false);

    $<HTMLInputElement>('#authenticator-code').value = '123 456';
    $<HTMLButtonElement>('[data-call="removeAuthenticator"]').click();
    await expect.poll(() => $('#authenticator-status').textContent).toBe('Not set up.');
    expect($('[data-call="removeAuthenticator"]').hidden).toBe(true);
    // Without the app, deleteAccount's request follows at once.
    open('deleteAccount');
    expect($('[data-needs-authenticator]').hidden).toBe(true);
    expect(request('deleteAccount')).toBe('Madauth.deleteAccount()\n(no arguments)');
    const [, sent] = [...vi.mocked(fetch).mock.calls].reverse().find(([url]: [unknown, RequestInit?]) => String(url).endsWith('/auth/authenticator/remove')) as [string, RequestInit];
    expect(JSON.parse(String(sent.body))).toEqual({ code: '123456' });
  });

  it('opens the dialog on the sign-in methods from the button below the claims, and shows what it resolved to', async () => {
    const button = $<HTMLButtonElement>('#manage-methods');
    // Between the claims and the authenticator app.
    expect(button.compareDocumentPosition($('.claims')) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy();
    expect(button.compareDocumentPosition($('.authenticator')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(button.textContent.replace(/\s+/g, ' ').trim()).toBe('Manage Sign-In Methods Madauth.showManageSignInMethodsDialog()');

    button.click();
    const dialog = () => document.querySelector('madauth-login')?.shadowRoot;
    await expect.poll(() => dialog()?.querySelector('h2')?.textContent).toBe('Sign-in and security');
    await expect.poll(() => dialog()!.querySelector('[data-action="done"]')).not.toBeNull();
    dialog()!.querySelector<HTMLButtonElement>('[data-action="done"]')!.click();
    // Below the button, not in the authenticator app's box.
    await expect.poll(() => $('#methods-output pre').textContent).toBe('Madauth.showManageSignInMethodsDialog()\n{\n  "isSuccess": true\n}');
    expect($('#methods-output').hidden).toBe(false);
    expect($('#output').textContent).not.toContain('manageSignInMethods');
    expect($('#methods-status').textContent).toBe('Google');
  });

  it('deletes the account only after a confirmation, and shows the result below the sign-in button', async () => {
    open('deleteAccount');
    vi.mocked(confirm).mockReturnValueOnce(false);
    execute('deleteAccount').click();
    await expect.poll(() => response('deleteAccount')).toBe('Cancelled.');
    expect($('#sign-in').hidden).toBe(true);
    expect($('#last-response').hidden).toBe(true);

    execute('deleteAccount').click();

    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    expect($('#api').hidden).toBe(true);
    expect(sessionUser).toBeNull();
    // The API is gone with the session, so the result lands where the user can see it; the rows are clean.
    await expect.poll(() => $('#last-response').hidden).toBe(false);
    expect($('#last-response').textContent).toContain('Madauth.deleteAccount()');
    expect($('#last-response').textContent).toContain('"isSuccess": true');
    expect(response('deleteAccount')).toBe('');
  });

  it("resets a user's sign-in only after a confirmation; resetting yourself signs you out", async () => {
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);
    open('resetSignIn');
    // The address is the one the other admin calls target.
    type(param('getClaims', 'email'), 'bob@example.com');
    expect(request('resetSignIn')).toBe(`Madauth.admin.resetSignIn(email)\n${JSON.stringify({ email: 'bob@example.com' }, null, 2)}`);
    vi.mocked(confirm).mockReturnValueOnce(false);
    execute('resetSignIn').click();
    await expect.poll(() => response('resetSignIn')).toBe('Cancelled.');
    expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).endsWith('/auth/admin/sign-in/reset'))).toBe(false);

    execute('resetSignIn').click();
    await expect.poll(() => response('resetSignIn')).toContain('"userId": "usr_2"');
    expect(vi.mocked(confirm)).toHaveBeenLastCalledWith(expect.stringContaining('bob@example.com'));
    expect($('#sign-in').hidden).toBe(true);

    // Her own reset is asked as such, and ends her session: the page signs her out, and the result lands below the sign-in button.
    type(param('resetSignIn', 'email'), 'Ada@example.com');
    execute('resetSignIn').click();
    await expect.poll(() => vi.mocked(confirm).mock.lastCall?.[0]).toContain('Reset your own sign-in');
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    await expect.poll(() => $('#last-response').hidden).toBe(false);
    expect($('#last-response').textContent).toContain('Madauth.admin.resetSignIn(email)');
    expect($('#last-response').textContent).toContain('"userId": "usr_1"');
  });

  it('tells a user without the role admin why the admin calls fail, and loads no settings for them', async () => {
    const { claims: _, ...bob } = { ...ada, id: 'usr_2', name: 'Bob', email: 'bob@example.com' };
    signInAs = bob;
    const requestsBefore = vi.mocked(fetch).mock.calls.length;
    gis.callback!({ credential: 'token' });

    await expect.poll(() => $('#api').hidden).toBe(false);
    // The previous user's result (her own reset) is gone with the new sign-in.
    expect($('#last-response').hidden).toBe(true);
    expect($('#admin-note').hidden).toBe(false);
    expect($('#admin-note').textContent).toContain('forbidden');
    // The sentence about madauth.com is only for that host.
    expect($('#admin-note [data-hosted]').hidden).toBe(true);
    expect(execute('setSettings').disabled).toBe(true);
    open('setSettings');
    expect($('#settings-unloaded').hidden).toBe(false);
    expect(request('setSettings')).toContain('Call getSettings first.');
    const paths = vi.mocked(fetch).mock.calls.slice(requestsBefore).map(([url]) => new URL(String(url)).pathname);
    expect(paths).not.toContain('/auth/admin/settings/get');
    // The providers' dialog doesn't open for him: the response says why.
    $<HTMLButtonElement>('#admin-dialog').click();
    await expect.poll(() => $('#admin-output').hidden).toBe(false);
    expect($('#admin-output pre').textContent).toContain('"code": "forbidden"');
    expect(document.querySelector('madauth-login')?.shadowRoot?.querySelector('dialog')?.open ?? false).toBe(false);

    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    signInAs = ada;
  });

  it('gives each OpenID Connect provider in the settings a row after GitHub, which switches it on with its policy', async () => {
    settings.gitlab = method(false);
    gis.callback!({ credential: 'token' });
    await expect.poll(() => execute('setSettings').disabled).toBe(false);

    const rows = () => [...document.querySelectorAll<HTMLElement>('table.methods tr')].map((tr) => tr.querySelector('input')!.id);
    expect(rows().slice(0, 3)).toEqual(['method-google', 'method-github', 'method-gitlab']);
    expect($('tr[data-provider="gitlab"]').textContent).toContain('gitlab (OpenID Connect)');
    expect($<HTMLInputElement>('#method-gitlab').checked).toBe(false);
    open('setSettings');
    $<HTMLInputElement>('#method-gitlab').checked = true;
    changed($('#method-gitlab'));
    $<HTMLSelectElement>('#policy-gitlab').value = 'optional';
    changed($('#policy-gitlab'));
    const sent = JSON.parse(request('setSettings')!.split('\n').slice(1).join('\n')) as { methods: Record<string, unknown> };
    expect(sent.methods.gitlab).toEqual({ allowAsSignInMethod: true, secondFactor: 'optional' });
    execute('setSettings').click();

    await expect.poll(() => settings.gitlab?.enabled).toBe(true);
    expect(settings.gitlab?.secondFactor).toBe('optional');
    // Shown again from the answer, once.
    await expect.poll(() => response('setSettings')).toContain('"gitlab"');
    expect(document.querySelectorAll('tr[data-provider="gitlab"]')).toHaveLength(1);
    expect($<HTMLInputElement>('#method-gitlab').checked).toBe(true);

    delete settings.gitlab;
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
  });

  it('leaves the boxes as the user set them when setSettings is refused', async () => {
    gis.callback!({ credential: 'token' });
    await expect.poll(() => execute('setSettings').disabled).toBe(false);

    open('setSettings');
    $<HTMLInputElement>('#method-google').checked = false;
    $<HTMLInputElement>('#method-github').checked = false;
    $<HTMLInputElement>('#method-password').checked = false;
    $<HTMLInputElement>('#method-authenticator').checked = false;
    $<HTMLInputElement>('#method-email-link').checked = false;
    execute('setSettings').click();

    await expect.poll(() => response('setSettings')).toContain('invalid_settings');
    expect($<HTMLInputElement>('#method-google').checked).toBe(false);
    expect($<HTMLInputElement>('#method-password').checked).toBe(false);
    expect(execute('setSettings').disabled).toBe(false);

    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
  });

  it('shows a late response below the sign-in button when nobody is signed in, and drops it once someone else is', async () => {
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);
    let release!: () => void;
    holdClaims = new Promise((resolve) => (release = resolve));
    open('getClaims');
    execute('getClaims').click();
    expect(execute('getClaims').getAttribute('aria-disabled')).toBe('true');

    // Signed out before the answer: the user still sees it, below the sign-in button.
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    release();
    await expect.poll(() => $('#last-response').hidden).toBe(false);
    expect($('#last-response').textContent).toContain('Madauth.admin.getClaims(email)');
    expect($('#last-response').textContent).toContain('"userId": "usr_1"');
    expect(response('getClaims')).toBe('');
    expect(execute('getClaims').getAttribute('aria-disabled')).toBeNull();

    // Someone else signed in before the answer: it is not theirs, and it is dropped.
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);
    expect($('#last-response').hidden).toBe(true);
    holdClaims = new Promise((resolve) => (release = resolve));
    open('getClaims');
    execute('getClaims').click();
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    const { claims: _, ...bob } = { ...ada, id: 'usr_2', name: 'Bob', email: 'bob@example.com' };
    signInAs = bob;
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);
    release();
    holdClaims = undefined;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect($('#last-response').hidden).toBe(true);
    expect(response('getClaims')).toBe('');

    // The account calls drop a late result the same way (it may hold recovery codes).
    authenticator = true;
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    signInAs = ada;
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#authenticator-status').textContent).toBe('Set up, 10 recovery codes left.');
    holdRemove = new Promise((resolve) => (release = resolve));
    $<HTMLInputElement>('#authenticator-code').value = '123456';
    $<HTMLButtonElement>('[data-call="removeAuthenticator"]').click();
    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    release();
    holdRemove = undefined;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect($('#authenticator-output').hidden).toBe(true);
    expect($('#output').textContent).toBe('');
    authenticator = false;
  });

  it('drops settings that arrive after the admin signed out', async () => {
    let release!: () => void;
    holdSettings = new Promise((resolve) => (release = resolve));
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#api').hidden).toBe(false);

    $<HTMLButtonElement>('#sign-out').click();
    await expect.poll(() => $('#sign-in').hidden).toBe(false);
    release();
    holdSettings = undefined;
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect($<HTMLInputElement>('#method-google').checked).toBe(false);
    expect(execute('setSettings').disabled).toBe(true);
  });

  it('acts as another user: the banner, their data, nothing left of the own, and back', async () => {
    signInAs = ada;
    gis.callback!({ credential: 'token' });
    await expect.poll(() => $('#user-email').textContent).toBe(ada.email);
    const banner = () => $('madauth-impersonation-banner').shadowRoot!.querySelector('.banner');
    expect(banner()).toBeNull();
    open('getClaims');
    execute('getClaims').click();
    await expect.poll(() => response('getClaims')).toContain('admin');
    open('startImpersonation');
    type(param('startImpersonation', 'email'), grace.email);
    type(param('startImpersonation', 'reason'), 'Ticket 4711');
    expect(request('startImpersonation')).toContain('"reason": "Ticket 4711"');
    execute('startImpersonation').click();

    await expect.poll(() => $('#user-email').textContent).toBe(grace.email);
    await expect.poll(() => banner()?.textContent).toContain(grace.email);
    await expect.poll(() => $('#last-response').hidden).toBe(false);
    expect($('#last-response').textContent).toContain('"notified": true');
    expect(response('getClaims')).toBe('');
    expect(param('startImpersonation', 'reason').value).toBe('');

    banner()!.querySelector('button')!.click();
    await expect.poll(() => $('#user-email').textContent).toBe(ada.email);
    await expect.poll(() => banner()).toBeNull();
  });

  it('switches between light and dark theme when the theme button is clicked', () => {
    const root = document.documentElement;
    const toggle = $<HTMLButtonElement>('#theme-toggle');
    const initial = root.dataset.theme!;
    const other = initial === 'dark' ? 'light' : 'dark';
    expect(['light', 'dark']).toContain(initial);
    expect(toggle.getAttribute('aria-label')).toBe(`Switch to ${other} theme`);

    toggle.click();

    expect(root.dataset.theme).toBe(other);
    expect(toggle.getAttribute('aria-label')).toBe(`Switch to ${initial} theme`);

    toggle.click();

    expect(root.dataset.theme).toBe(initial);
  });
});

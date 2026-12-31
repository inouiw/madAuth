// The admin dialog, Madauth.showAdminDialog(): the server's sign-in providers. See "Providers" in docs/server.md.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './index.js';
import { Madauth } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { Password } from './providers/password.js';
import { SERVER, fakeServer, grace, resetAll, settle, type FakeServer } from './test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
});
afterEach(resetAll);

const login = (): MadauthLogin | null => document.querySelector('madauth-login');
const $ = <T extends HTMLElement = HTMLElement>(selector: string) => login()!.shadowRoot!.querySelector<T>(selector);
const $$ = (selector: string) => [...login()!.shadowRoot!.querySelectorAll<HTMLElement>(selector)];
/** The text of an element, with the whitespace of the template collapsed. */
const text = (selector: string) => $(selector)!.textContent.replace(/\s+/g, ' ').trim();

async function click(selector: string): Promise<void> {
  const element = $<HTMLButtonElement>(selector);
  if (!element) throw new Error(`No ${selector}`);
  element.click();
  await settle();
}

/** Types into a field of the form, as the admin does. */
async function type(name: string, value: string): Promise<void> {
  const field = $<HTMLInputElement>(`form.provider-form [name="${name}"]`)!;
  field.value = value;
  field.dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
}

async function tick(name: string, checked: boolean): Promise<void> {
  const box = $<HTMLInputElement>(`form.provider-form input[name="${name}"]`)!;
  box.checked = checked;
  box.dispatchEvent(new Event('change', { bubbles: true }));
  await settle();
}

async function save(): Promise<void> {
  $<HTMLFormElement>('form.provider-form')!.requestSubmit();
  await settle();
}

const rows = () => $$('[data-provider]').map((row) => row.textContent.replace(/\s+/g, ' ').trim());
const sent = (server: FakeServer, path: string) => server.requests.filter((r) => r.path === path).map((r) => r.body);

/** Grace, an admin, signed in, on a server with Google and `oidc`; resolves to the pending call. */
async function openAdmin(server = fakeServer()) {
  server.user ??= { ...grace, claims: { roles: ['admin'] } };
  server.claims.set(grace.email!, { roles: ['admin'] });
  await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
  const result = Madauth.showAdminDialog();
  await settle();
  return { server, result };
}

const GITLAB = { id: 'gitlab', name: 'GitLab', secondFactor: 'none' as const, on: true, issuer: 'https://gitlab.com', clientId: 'gl-client' };

describe('<madauth-login> for admins: the sign-in providers', () => {
  it('DA1: lists the providers with their state, adds an OpenID Connect provider with its callback URL, switched on, and resolves when closed', async () => {
    const { server, result } = await openAdmin();

    expect(text('h2')).toBe('Sign-in providers');
    expect(rows()).toEqual(['Google Google · On, no second factor']);
    await click('[data-action="add-provider"]');
    expect(text('h2')).toBe('Add a provider');
    // Google is there already: the other built-in kinds, the presets and OpenID Connect are left.
    expect($$('[data-kind]').map((row) => row.dataset.kind)).toEqual(['github', 'microsoft', 'apple', 'facebook', 'x', 'gitlab', 'linkedin', 'slack', 'oidc', 'connection']);
    await click('[data-kind="oidc"]');
    expect(text('h2')).toBe('Add OpenID Connect');

    // Browsers compile the id's pattern with the v flag, which wants the dash escaped; an invalid one checks nothing.
    const pattern = new RegExp(`^(?:${$<HTMLInputElement>('input[name="id"]')!.pattern})$`, 'v');
    expect(['gitlab', 'my-idp'].map((id) => pattern.test(id))).toEqual([true, true]);
    expect(['GitLab', 'g', '1idp'].map((id) => pattern.test(id))).toEqual([false, false, false]);

    // The callback URL to register at the provider follows the id as it is typed.
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/<id>/callback`);
    await type('id', 'gitlab');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/gitlab/callback`);
    await type('name', 'GitLab');
    await type('issuer', 'https://gitlab.com');
    // Anyone signs up at gitlab.com, with a preset or without: its addresses can't be marked as verified.
    expect($('input[name="trustEmail"]')).toBeNull();
    await type('clientId', 'gl-client');
    await type('clientSecret', 'gl-secret');
    await type('scopes', 'read_user');
    expect($('select[name="secondFactor"]')).toBeNull();
    await tick('on', true);
    $<HTMLSelectElement>('select[name="secondFactor"]')!.value = 'optional';
    $('select[name="secondFactor"]')!.dispatchEvent(new Event('change', { bubbles: true }));
    expect(text('form.provider-form .submit')).toBe('Add GitLab');
    await save();

    expect(text('h2')).toBe('Sign-in providers');
    expect(text('.notice')).toBe('Added.');
    expect(rows()).toEqual(['Google Google · On, no second factor', 'GitLab OpenID Connect · gitlab · On, second factor optional']);
    expect(sent(server, '/auth/admin/providers/add')).toEqual([
      { kind: 'oidc', id: 'gitlab', name: 'GitLab', issuer: 'https://gitlab.com', clientId: 'gl-client', clientSecret: 'gl-secret', scopes: 'read_user' },
    ]);
    // Only its entry of the settings: the server changes it in the stored list.
    expect(sent(server, '/auth/admin/settings/method')).toEqual([{ method: 'gitlab', setting: { allowAsSignInMethod: true, secondFactor: 'optional' } }]);
    expect(sent(server, '/auth/admin/settings/set')).toEqual([]);

    // Opening listed the providers once: to find out whether Grace may see them.
    expect(sent(server, '/auth/admin/providers/list').length).toBe(2);
    expect($('.callback-url')).toBeNull();
    await click('[data-provider="gitlab"]');
    expect($('.callback-url')!.getAttribute('aria-labelledby')).toBe('callback-url-label');
    expect(text('#callback-url-label')).toBe('Callback URL');
    await click('[data-action="back-to-providers"]');

    await click('[data-action="done"]');
    expect(await result).toEqual({ isSuccess: true });
  });

  it('DA9: adds Apple with its Services ID, Team ID, Key ID, the key file’s text and the App IDs, and changes the App IDs later', async () => {
    const { server } = await openAdmin();
    await click('[data-action="add-provider"]');
    await click('[data-kind="apple"]');
    expect(text('h2')).toBe('Add Apple');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/apple/callback`);
    expect($('textarea[name="clientSecret"]')).not.toBeNull();
    expect(text('label[for="provider-client-secret"]')).toBe('Private key');
    await type('clientId', 'com.example.app.web');
    await type('teamId', 'TEAM123456');
    await type('keyId', 'KEY1234567');
    await type('clientSecret', '-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----');
    await type('bundleIds', 'com.example.app');
    await save();

    expect(rows()).toContain('Apple Apple · Off');
    expect(sent(server, '/auth/admin/providers/add')).toEqual([
      { kind: 'apple', clientId: 'com.example.app.web', clientSecret: '-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----', teamId: 'TEAM123456', keyId: 'KEY1234567', bundleIds: 'com.example.app' },
    ]);

    // The form shows the ids again (never the key), and sends only a change.
    await click('[data-provider="apple"]');
    expect($<HTMLInputElement>('input[name="teamId"]')!.value).toBe('TEAM123456');
    expect($<HTMLInputElement>('input[name="keyId"]')!.value).toBe('KEY1234567');
    expect($<HTMLInputElement>('input[name="bundleIds"]')!.value).toBe('com.example.app');
    expect($<HTMLTextAreaElement>('textarea[name="clientSecret"]')!.value).toBe('');
    expect(text('textarea[name="clientSecret"] ~ .hint')).toContain('Leave empty to keep the current one.');
    await type('bundleIds', 'com.example.app com.example.app.mac');
    await save();
    expect(sent(server, '/auth/admin/providers/update')).toEqual([{ id: 'apple', bundleIds: 'com.example.app com.example.app.mac' }]);
  });

  it('DA8: adds Microsoft with whose accounts sign in, one organization’s by its tenant id, and changes it later', async () => {
    const { server } = await openAdmin();
    await click('[data-action="add-provider"]');
    await click('[data-kind="microsoft"]');
    expect(text('h2')).toBe('Add Microsoft');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/microsoft/callback`);
    expect($$('select[name="tenantChoice"] option').map((option) => option.textContent)).toEqual([
      'Choose…',
      'Work, school and personal accounts',
      'Work and school accounts',
      'Personal accounts only',
      'One organization’s accounts',
    ]);
    expect($('input[name="tenantId"]')).toBeNull();
    const tenant = $<HTMLSelectElement>('select[name="tenantChoice"]')!;
    tenant.value = 'single';
    tenant.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
    await type('tenantId', 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
    await type('clientId', '11111111-2222-3333-4444-555555555555');
    await type('clientSecret', 'ms-secret');
    await save();

    expect(rows()).toContain('Microsoft Microsoft · Off');
    expect(sent(server, '/auth/admin/providers/add')).toEqual([
      { kind: 'microsoft', clientId: '11111111-2222-3333-4444-555555555555', clientSecret: 'ms-secret', tenant: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' },
    ]);

    // The form shows the tenant again, and sends only a change.
    await click('[data-provider="microsoft"]');
    expect($<HTMLSelectElement>('select[name="tenantChoice"]')!.value).toBe('single');
    expect($<HTMLInputElement>('input[name="tenantId"]')!.value).toBe('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
    const change = $<HTMLSelectElement>('select[name="tenantChoice"]')!;
    change.value = 'organizations';
    change.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
    await save();
    expect(sent(server, '/auth/admin/providers/update')).toEqual([{ id: 'microsoft', tenant: 'organizations' }]);
  });

  it('DA2: changes only what changed, keeps the secret when it is left empty, and switches the provider off', async () => {
    const server = fakeServer();
    server.oidc = [{ ...GITLAB }];
    await openAdmin(server);

    await click('[data-provider="gitlab"]');
    expect(text('h2')).toBe('GitLab');
    // The id and the issuer can't change.
    expect($('input[name="id"]')).toBeNull();
    expect(text('.issuer')).toBe('https://gitlab.com');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/gitlab/callback`);
    expect($<HTMLInputElement>('input[name="on"]')!.checked).toBe(true);
    await type('name', 'GitLab EE');
    await tick('on', false);
    await save();

    expect(text('.notice')).toBe('Saved.');
    expect(sent(server, '/auth/admin/providers/update')).toEqual([{ id: 'gitlab', name: 'GitLab EE' }]);
    expect(sent(server, '/auth/admin/settings/method')).toEqual([{ method: 'gitlab', setting: null }]);
    expect(rows()).toContain('GitLab EE OpenID Connect · gitlab · Off');

    // Nothing changed: nothing is sent.
    await click('[data-provider="gitlab"]');
    await save();
    expect(sent(server, '/auth/admin/providers/update')).toHaveLength(1);
    expect(sent(server, '/auth/admin/settings/method')).toHaveLength(1);
  });

  it('DA3: a removal is confirmed with how many users sign in with the provider alone, counted before anything is removed', async () => {
    const server = fakeServer();
    server.oidc = [{ ...GITLAB }];
    server.usersAlone.gitlab = 2;
    await openAdmin(server);

    await click('[data-provider="gitlab"]');
    await click('[data-action="remove-provider"]');
    expect(text('h2')).toBe('Remove GitLab?');
    expect(text('.lead')).toBe('2 users sign in with it alone and can’t sign in until it is back, or an admin resets their sign-in.');
    expect(text('.hint')).toBe('Its users’ accounts stay: adding it again with the same issuer brings their sign-ins back.');
    expect(sent(server, '/auth/admin/providers/remove')).toEqual([{ id: 'gitlab', dryRun: true }]);
    expect(server.oidc).toHaveLength(1);

    await click('[data-action="back-to-provider"]');
    expect(text('h2')).toBe('GitLab');
    await click('[data-action="remove-provider"]');
    await click('[data-action="confirm-remove"]');

    expect(text('.notice')).toBe('Removed.');
    expect(server.oidc).toEqual([]);
    expect(rows()).toEqual(['Google Google · On, no second factor']);
  });

  it('DA4: a user who is no admin, or nobody, gets the error and no dialog', async () => {
    const server = fakeServer();
    server.user = grace;
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });

    expect(await Madauth.showAdminDialog()).toMatchObject({ isSuccess: false, error: { code: 'forbidden' } });
    expect(login()?.shadowRoot?.querySelector('dialog')?.open ?? false).toBe(false);
    await Madauth.signOut();
    expect(await Madauth.showAdminDialog()).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
  });

  it('DA5: a change that needs a recent sign-in goes through the sign-in and back to the form, with what was typed', async () => {
    const server = fakeServer();
    server.accounts.get(grace.email!)!.verified = true;
    server.staleSignIn = true;
    await openAdmin(server);
    await click('[data-action="add-provider"]');
    await click('[data-kind="github"]');
    await type('clientId', 'Ov23li');
    await type('clientSecret', 'gh-secret');
    await save();

    expect($('.error')!.dataset.code).toBe('reauth_required');
    expect(text('.error')).toContain('sign in again to change the providers');
    await click('[data-action="sign-in-again"]');
    server.staleSignIn = false;
    $<HTMLInputElement>('form.signin input[name="email"]')!.value = 'grace@example.com';
    $<HTMLInputElement>('form.signin input[name="password"]')!.value = 'correct horse battery';
    $<HTMLFormElement>('form.signin')!.requestSubmit();
    await settle();

    expect(text('h2')).toBe('Add GitHub');
    expect($<HTMLInputElement>('input[name="clientId"]')!.value).toBe('Ov23li');
    await save();
    expect(text('.notice')).toBe('Added.');
    expect(sent(server, '/auth/admin/providers/add').at(-1)).toEqual({ kind: 'github', clientId: 'Ov23li', clientSecret: 'gh-secret' });
  });

  it('DA6: shows what the server refused, and a provider added before its settings were refused is changed when saved again', async () => {
    const server = fakeServer();
    server.settingsRefused = 'A policy needs a second factor that is on: passkeys, the app or SMS codes.';
    await openAdmin(server);
    await click('[data-action="add-provider"]');
    await click('[data-kind="github"]');
    await type('clientId', 'Ov23li');
    await type('clientSecret', 'gh-secret');
    await tick('on', true);
    await save();

    expect(text('.error')).toBe('A policy needs a second factor that is on: passkeys, the app or SMS codes.');
    expect(text('h2')).toBe('GitHub');
    server.settingsRefused = undefined;
    await save();
    expect(text('.notice')).toBe('Saved.');
    expect(sent(server, '/auth/admin/providers/add')).toHaveLength(1);
    expect(rows()).toContain('GitHub GitHub · On, no second factor');
  });

  it('DA7: speaks the dialog’s language', async () => {
    const server = fakeServer();
    server.oidc = [{ ...GITLAB, on: false }];
    server.usersAlone.gitlab = 1;
    await openAdmin(server);
    Madauth.setLocale('de');
    await settle();

    expect(text('h2')).toBe('Anmeldeanbieter');
    expect(rows()).toContain('GitLab OpenID Connect · gitlab · Aus');
    await click('[data-provider="gitlab"]');
    await click('[data-action="remove-provider"]');
    expect(text('.lead')).toBe('1 Nutzer meldet sich nur damit an und kann sich nicht anmelden, bis er wieder da ist oder ein Admin seine Anmeldung zurücksetzt.');
  });

  it('DA12: adds a preset’s provider: LinkedIn with its id and name filled in and no issuer to type, GitLab with gitlab.com’s, which a self-hosted one changes', async () => {
    const { server } = await openAdmin();
    await click('[data-action="add-provider"]');
    await click('[data-kind="linkedin"]');
    expect(text('h2')).toBe('Add LinkedIn');
    expect($<HTMLInputElement>('input[name="id"]')!.value).toBe('linkedin');
    expect($('input[name="issuer"]')).toBeNull();
    expect($<HTMLInputElement>('input[name="name"]')!.required).toBe(false);
    expect($<HTMLInputElement>('input[name="name"]')!.placeholder).toBe('LinkedIn');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/linkedin/callback`);
    // Anyone signs up at LinkedIn: its addresses can't be marked as verified wholesale.
    expect($('input[name="trustEmail"]')).toBeNull();
    await type('clientId', 'li-client');
    await type('clientSecret', 'li-secret');
    expect(text('form.provider-form .submit')).toBe('Add LinkedIn');
    await save();
    expect(rows()).toContain('LinkedIn LinkedIn · linkedin · Off');

    await click('[data-action="add-provider"]');
    await click('[data-kind="gitlab"]');
    expect($<HTMLInputElement>('input[name="issuer"]')!.value).toBe('https://gitlab.com');
    expect($('input[name="trustEmail"]')).toBeNull();
    await type('id', 'gitlab-corp');
    await type('name', 'Corp GitLab');
    await type('issuer', 'https://gitlab.example.com');
    // A self-hosted GitLab's operator may vouch for its addresses.
    expect($('input[name="trustEmail"]')).not.toBeNull();
    await type('clientId', 'gl-client');
    await type('clientSecret', 'gl-secret');
    await save();
    expect(sent(server, '/auth/admin/providers/add')).toEqual([
      { kind: 'oidc', preset: 'linkedin', id: 'linkedin', clientId: 'li-client', clientSecret: 'li-secret' },
      { kind: 'oidc', preset: 'gitlab', id: 'gitlab-corp', name: 'Corp GitLab', issuer: 'https://gitlab.example.com', clientId: 'gl-client', clientSecret: 'gl-secret', trustEmail: false },
    ]);
    expect(rows()).toContain('Corp GitLab GitLab · gitlab-corp · Off');
  });

  it('DA13: adds Facebook and X once each, with their client ID and secret', async () => {
    const { server } = await openAdmin();
    await click('[data-action="add-provider"]');
    await click('[data-kind="facebook"]');
    expect(text('h2')).toBe('Add Facebook');
    expect(text('.callback-url')).toBe(`${SERVER}/auth/providers/facebook/callback`);
    expect($('input[name="issuer"]')).toBeNull();
    expect($('input[name="id"]')).toBeNull();
    await type('clientId', '1234567890');
    await type('clientSecret', 'fb-secret');
    await save();
    await click('[data-action="add-provider"]');
    await click('[data-kind="x"]');
    await type('clientId', 'x-client');
    await type('clientSecret', 'x-secret');
    await save();
    expect(sent(server, '/auth/admin/providers/add')).toEqual([
      { kind: 'facebook', clientId: '1234567890', clientSecret: 'fb-secret' },
      { kind: 'x', clientId: 'x-client', clientSecret: 'x-secret' },
    ]);
    expect(rows()).toEqual(['Google Google · On, no second factor', 'Facebook Facebook · Off', 'X X · Off']);
    await click('[data-action="add-provider"]');
    expect($('[data-kind="facebook"]')).toBeNull();
    expect($('[data-kind="x"]')).toBeNull();
  });
});

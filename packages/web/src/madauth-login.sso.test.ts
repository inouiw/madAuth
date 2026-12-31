// Enterprise connections in the dialog: the address first, and the connection's form for admins. See "Enterprise
// connections" in docs/server.md.
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import './index.js';
import { Madauth } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { EmailLink } from './providers/email-link.js';
import { Password } from './providers/password.js';
import type { SignInProvider } from './providers/provider.js';
import { SERVER, fakeServer, grace, resetAll, settle, type FakeServer } from './test-helpers.js';

let assign: MockInstance<typeof window.location.assign>;
beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
});
afterEach(resetAll);

const ACME = { id: 'acme', name: 'Acme', secondFactor: 'none' as const, domains: ['acme.com'], issuer: 'https://idp.acme.com' };

const login = (): MadauthLogin => document.querySelector('madauth-login')!;
const $ = <T extends HTMLElement = HTMLElement>(selector: string) => login().shadowRoot!.querySelector<T>(selector);
const text = (selector: string) => $(selector)!.textContent.replace(/\s+/g, ' ').trim();
const sent = (server: FakeServer, path: string) => server.requests.filter((r) => r.path === path).map((r) => r.body);

async function click(selector: string): Promise<void> {
  $<HTMLButtonElement>(selector)!.click();
  await settle();
}

async function open(set: (server: FakeServer) => void = () => {}, providers: SignInProvider[] = [new Password(), new EmailLink()], options: Parameters<typeof Madauth.showSignInDialog>[0] = {}) {
  const server = fakeServer();
  server.google = false;
  server.methods['email-link'] = true;
  server.oidc.push({ ...ACME });
  set(server);
  await Madauth.initialize({ serverUrl: SERVER, providers });
  void Madauth.showSignInDialog(options);
  await settle();
  return server;
}

async function enter(email: string): Promise<void> {
  $<HTMLInputElement>('form.address-first input[name="email"]')!.value = email;
  $<HTMLFormElement>('form.address-first')!.requestSubmit();
  await settle();
}

describe('the address first', () => {
  it('SS1: an address of a connected domain goes on at the company, whose name nothing told before', async () => {
    const server = await open();
    expect($('form.address-first')).not.toBeNull();
    expect($('input[type="password"]')).toBeNull();
    expect($('[data-method="email-link"]')).toBeNull();
    expect(login().shadowRoot!.textContent).not.toContain('Acme');

    await enter('linus@acme.com');
    expect(sent(server, '/auth/sso/find')).toEqual([{ email: 'linus@acme.com' }]);
    expect(assign).toHaveBeenCalledOnce();
    const target = String(assign.mock.calls[0]![0]);
    expect(target).toMatch(new RegExp(`^${SERVER}/auth/providers/acme/start\\?return_to=`));
    // The address goes in a cookie, not in the URL.
    expect(target).not.toContain('linus');
  });

  it('SS2: any other address goes on with the methods as they are, the address filled in and the password next', async () => {
    await open();
    await enter('grace@example.com');
    expect(assign).not.toHaveBeenCalled();
    expect($('form.address-first')).toBeNull();
    expect($<HTMLInputElement>('form.signin input[name="email"]')!.value).toBe('grace@example.com');
    expect(login().shadowRoot!.activeElement).toBe($('form.signin input[name="password"]'));
    expect($('[data-method="email-link"]')).not.toBeNull();
    // The next opening asks again.
    login().shadowRoot!.querySelector<HTMLButtonElement>('button.close')!.click();
    await settle();
    void Madauth.showSignInDialog();
    await settle();
    expect($('form.address-first')).not.toBeNull();
  });

  it('SS3: the other methods can be had without it, and a wrong address is told', async () => {
    await open();
    await enter('linus@acme');
    expect(text('.notice.error')).toBe('Please enter a valid email address.');
    await click('[data-action="other-ways"]');
    expect($('form.signin input[name="password"]')).not.toBeNull();
  });

  it('SS4: with nothing but the company sign-in, an address without one is told so', async () => {
    await open((server) => {
      server.password = false;
      server.emailLink = false;
    }, []);
    expect($('[data-action="other-ways"]')).toBeNull();
    await enter('grace@example.com');
    expect(text('.notice')).toBe('There is no company sign-in for this email address.');
    expect($('form.address-first')).not.toBeNull();
  });

  it('SS5: "Create account" asks for it too', async () => {
    await open(undefined, undefined, { view: 'signup' });
    expect($('form.signup')).toBeNull();
    await enter('new@example.com');
    expect($<HTMLInputElement>('form.signup input[name="email"]')!.value).toBe('new@example.com');
  });

  it('SS6: without a connection that is on, nothing changes', async () => {
    const server = await open((s) => (s.oidc[0]!.on = false));
    expect(Madauth.sso.available).toBe(false);
    expect($('form.address-first')).toBeNull();
    expect($('form.signin input[name="password"]')).not.toBeNull();
    expect(await Madauth.sso.signIn({ email: 'linus@acme.com' })).toEqual({ isSuccess: true, connection: null });
    expect(sent(server, '/auth/sso/find')).toEqual([]);
  });

  it('SS7: back with an error of the connection, the dialog says what to do, in both languages', async () => {
    for (const [locale, part] of [['en', 'no account for your email address yet'], ['de', 'noch kein Konto']] as const) {
      resetAll();
      const server = fakeServer();
      server.oidc.push({ ...ACME });
      window.location.hash = '#madauth_error=sso_sign_up_disabled&madauth_method=acme';
      await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()], locale });
      void Madauth.showSignInDialog();
      await settle();
      expect($('.notice.error')!.dataset.code).toBe('sso_sign_up_disabled');
      expect(text('.notice.error')).toContain(part);
    }
  });
});

describe("a user's connection among their methods", () => {
  it('SS8: has the name and the policy the public settings leave out', async () => {
    const server = fakeServer();
    server.user = grace;
    server.oidc.push({ ...ACME, secondFactor: 'required' });
    server.linked.set(grace.email!, new Set(['acme']));
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    const overview = await Madauth.methods.overview();
    if (!overview.isSuccess) throw new Error(overview.error.message);
    expect(overview.signInMethods.find((m) => m.method === 'acme')).toMatchObject({ name: 'Acme', signIn: true, canAdd: false });
    expect(overview.secondFactor).toMatchObject({ status: 'required', askedBy: ['acme'] });

    void Madauth.showManageSignInMethodsDialog();
    await settle();
    expect(text('[data-row="method:acme"]')).toContain('Acme');
    expect(text('[data-section="second-factors"]')).toContain('Acme');
  });
});

describe('the form of a connection', () => {
  const type = async (name: string, value: string) => {
    const field = $<HTMLInputElement>(`form.provider-form [name="${name}"]`)!;
    field.value = value;
    field.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
  };
  const tick = async (name: string, checked: boolean) => {
    const box = $<HTMLInputElement>(`form.provider-form input[name="${name}"]`)!;
    box.checked = checked;
    box.dispatchEvent(new Event('change', { bubbles: true }));
    await settle();
  };
  const save = async () => {
    $<HTMLFormElement>('form.provider-form')!.requestSubmit();
    await settle();
  };

  it('SS9: adds one with its domains, shows its start link, and changes only what differs', async () => {
    const server = fakeServer();
    server.user = { ...grace, claims: { roles: ['admin'] } };
    server.claims.set(grace.email!, { roles: ['admin'] });
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    void Madauth.showAdminDialog();
    await settle();
    await click('[data-action="add-provider"]');
    await click('[data-kind="connection"]');
    expect(text('h2')).toBe('Add Enterprise connection');
    // Its addresses are held to the domains instead.
    expect($('input[name="trustEmail"]')).toBeNull();
    expect($<HTMLInputElement>('input[name="signUp"]')!.checked).toBe(true);
    expect($('.start-url')).toBeNull();
    for (const [name, value] of [['id', 'acme'], ['name', 'Acme'], ['domains', ' acme.com acme.de '], ['issuer', 'https://idp.acme.com'], ['clientId', 'c'], ['clientSecret', 's']] as const) await type(name, value);
    await tick('on', true);
    await save();
    expect(sent(server, '/auth/admin/providers/add')).toEqual([{ kind: 'oidc', id: 'acme', name: 'Acme', issuer: 'https://idp.acme.com', clientId: 'c', clientSecret: 's', domains: 'acme.com acme.de', signUp: true }]);
    expect(text('[data-provider="acme"]')).toBe('Acme Enterprise connection · acme.com, acme.de · On, no second factor');

    await click('[data-provider="acme"]');
    expect(text('.start-url')).toBe(`${SERVER}/auth/providers/acme/start`);
    await tick('signUp', false);
    await save();
    await click('[data-provider="acme"]');
    await type('domains', 'acme.com');
    await save();
    expect(sent(server, '/auth/admin/providers/update')).toEqual([{ id: 'acme', signUp: false }, { id: 'acme', domains: 'acme.com' }]);
  });
});

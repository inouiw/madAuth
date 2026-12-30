// The methods view of Madauth.showManageSignInMethodsDialog(): a row per method and second factor, whether the
// user has it or not, and Madauth.methods.overview(), which says what goes into them. The setups behind the
// buttons are tested with their methods.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './index.js';
import { Madauth } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { Authenticator } from './providers/authenticator.js';
import { EmailLink } from './providers/email-link.js';
import { Passkey } from './providers/passkey.js';
import { Password } from './providers/password.js';
import { CODE, MASKED_PHONE, RECOVERY_CODES, SERVER, fakeServer, grace, resetAll, settle, stubWebAuthn, type FakeServer } from './test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
});
afterEach(resetAll);

const email = grace.email!;

const root = () => document.querySelector<MadauthLogin>('madauth-login')!.shadowRoot!;
const $ = <T extends Element = HTMLElement>(selector: string): T | null => root().querySelector<T>(selector);
const $$ = (selector: string): HTMLElement[] => [...root().querySelectorAll<HTMLElement>(selector)];

/** The text of an element, with the whitespace of the template collapsed. */
const text = (selector: string): string => $(selector)!.textContent.replace(/\s+/g, ' ').trim();

async function click(selector: string): Promise<void> {
  const element = $<HTMLButtonElement>(selector);
  if (!element) throw new Error(`No ${selector}`);
  element.focus();
  element.click();
  await settle();
}

const rowOf = (id: string) => `[data-row="${id}"]`;
const actionsOf = (id: string) => $$(`${rowOf(id)} [data-action]`).map((button) => button.dataset.action);
const statusOf = (id: string) => text(`${rowOf(id)} .status`);
const hintOf = (id: string) => text(`${rowOf(id)} .hint`);
const rowsIn = (section: string) => $$(`[data-section="${section}"] [part="method-row"]`).map((row) => row.dataset.row);

/** Grace's methods on a server as `set` leaves it: password, e-mail link and passkeys sign in, nothing asks for a second factor. */
async function open(set: (server: FakeServer) => void = () => {}): Promise<FakeServer> {
  stubWebAuthn({ id: 'cred-new' });
  const server = fakeServer();
  server.user = grace;
  server.google = false;
  server.passkey = { signIn: true, secondFactor: 'none' };
  server.methods['email-link'] = true;
  set(server);
  await Madauth.initialize({ serverUrl: SERVER, providers: [new Password(), new Authenticator(), new EmailLink(), new Passkey()] });
  void Madauth.showManageSignInMethodsDialog();
  await settle();
  return server;
}
const laptop = (server: FakeServer) => server.passkeys.set('cred-1', { email, id: 'acc_1', name: 'Laptop' });

describe('the rows of the sign-in methods', () => {
  it('MV1: a row per method, whether the user has it or not, with its status and what they can do', async () => {
    await open();

    expect(text('h2')).toBe('Sign-in and security');
    expect(rowsIn('sign-in-methods')).toEqual(['address', 'method:password', 'method:email-link', 'method:passkey']);
    expect(hintOf('address')).toBe(email);
    expect(['method:password', 'method:email-link', 'method:passkey'].map(statusOf)).toEqual(['Configured', 'Not set up', 'Not set up']);
    expect(actionsOf('method:email-link')).toEqual(['add']);
    expect(actionsOf('method:passkey')).toEqual(['add']);
    // No policy asks for a second factor, and there is no app whose codes to recover.
    expect($('[data-section="second-factors"]')).toBeNull();
    expect($('[data-section="recovery"]')).toBeNull();
  });

  it('MV2: the last way in has no "Remove"; with a second one, both have it', async () => {
    await open();
    expect(actionsOf('method:password')).toEqual(['change-password']);

    await click(`${rowOf('method:email-link')} [data-action="add"]`);
    expect(text('.notice')).toBe('Added.');
    expect(actionsOf('method:password')).toEqual(['change-password', 'remove']);
    expect(actionsOf('method:email-link')).toEqual(['remove']);
  });

  it('MV3: a method an admin switched off has no row, unless the user has it: then it says it doesn’t sign in, and can go', async () => {
    await open((server) => {
      server.methods['email-link'] = false;
    });
    expect($(rowOf('method:email-link'))).toBeNull();

    resetAll();
    await open((server) => {
      server.methods['email-link'] = false;
      server.linked.set(email, new Set(['email-link']));
    });
    expect(statusOf('method:email-link')).toBe('Configured');
    expect(hintOf('method:email-link')).toBe('You can’t sign in with this at the moment.');
    expect(actionsOf('method:email-link')).toEqual(['remove']);
    // It is no second way in.
    expect(actionsOf('method:password')).toEqual(['change-password']);
  });

  it('MV4: every passkey is listed under the row, which adds another', async () => {
    await open((server) => {
      laptop(server);
      server.passkeys.set('cred-2', { email, id: 'acc_2', name: 'Phone' });
    });

    expect(statusOf('method:passkey')).toBe('Configured');
    expect($$('[data-passkey] .label').map((label) => label.textContent)).toEqual(['Laptop', 'Phone']);
    expect(text('[data-passkey="acc_1"] .hint')).toBe('Not used yet');
    expect(actionsOf('method:passkey')).toEqual(['add', 'remove', 'remove']);
    expect($('[data-passkey="acc_2"] [data-action="remove"]')!.getAttribute('aria-label')).toBe('Remove Phone');
  });

  it('MV5: Apple and the providers an admin added have rows with "Connect", which goes to the provider', async () => {
    const server = await open((s) => {
      s.oidc = [
        { id: 'apple', name: 'Apple', kind: 'apple', secondFactor: 'none' },
        { id: 'acme', name: 'Acme', secondFactor: 'none' },
        { id: 'old', name: 'Old', secondFactor: 'none', on: false },
      ];
    });

    expect(rowsIn('sign-in-methods').slice(4)).toEqual(['method:apple', 'method:acme']);
    expect(hintOf('method:apple')).toBe('Use your Apple account');
    expect(actionsOf('method:apple')).toEqual(['connect']);
    expect($(`${rowOf('method:acme')} button`)!.getAttribute('aria-label')).toBe('Connect Acme');
    // Its mark, or an icon for a provider without one.
    expect($(`${rowOf('method:apple')} .mark svg`)).not.toBeNull();
    expect($(`${rowOf('method:acme')} svg`)).not.toBeNull();
    expect(server.requests.some((r) => r.path.includes('/providers/apple/'))).toBe(false);
  });

  it('MV6: a connected Apple account shows its address, and can be removed', async () => {
    const server = await open((s) => {
      s.oidc = [{ id: 'apple', name: 'Apple', kind: 'apple', secondFactor: 'none' }];
      s.linked.set(email, new Set(['apple']));
    });
    expect(statusOf('method:apple')).toBe('Configured');
    expect(hintOf('method:apple')).toBe(email);

    await click(`${rowOf('method:apple')} [data-action="remove"]`);
    expect(server.linked.get(email)!.has('apple')).toBe(false);
    expect(statusOf('method:apple')).toBe('Not set up');
  });
});

describe('the second factors', () => {
  const asks = (policy: 'optional' | 'required') => (server: FakeServer) => {
    server.policy.password = policy;
    server.methods.sms = true;
  };

  it('MV7: a policy that asks for one brings the section: off without one, enabled with one, required when it always asks', async () => {
    await open(asks('optional'));
    expect(rowsIn('second-factors')).toEqual(['factor:passkey', 'factor:authenticator', 'factor:sms']);
    expect(text('[data-section="second-factors"] .section-title .status')).toBe('Off');
    expect(actionsOf('factor:authenticator')).toEqual(['add']);
    expect(hintOf('factor:sms')).toBe('A code sent to your phone. Less secure: an SMS can be intercepted.');

    resetAll();
    await open((server) => {
      asks('optional')(server);
      server.phones.set(email, '+41791234567');
    });
    expect($('[data-section="second-factors"] .section-title .status')!.dataset.status).toBe('enabled');

    resetAll();
    await open(asks('required'));
    expect(text('[data-section="second-factors"] .section-title .status')).toBe('Required');
  });

  it('MV8: a passkey or an app that doesn’t sign in on its own is only here, and says so', async () => {
    await open((server) => {
      asks('optional')(server);
      server.passkey = { signIn: false, secondFactor: 'none' };
      laptop(server);
      server.authenticators.add(email);
      server.recoveryCodes.set(email, [...RECOVERY_CODES]);
    });

    expect(rowsIn('sign-in-methods')).toEqual(['address', 'method:password', 'method:email-link']);
    expect(hintOf('factor:passkey')).toBe('Your fingerprint, face or screen lock. Doesn’t sign you in on its own.');
    expect(actionsOf('factor:passkey')).toEqual(['add', 'remove']);
    expect(hintOf('factor:authenticator')).toContain('Doesn’t sign you in on its own.');
    expect(actionsOf('factor:authenticator')).toEqual(['manage-app']);
    expect(rowsIn('recovery')).toEqual(['recovery']);
  });

  it('MV9: a passkey that signs in on its own is managed above, and counts here', async () => {
    await open((server) => {
      asks('optional')(server);
      laptop(server);
    });

    expect(actionsOf('method:passkey')).toEqual(['add', 'remove']);
    expect(statusOf('factor:passkey')).toBe('Configured');
    expect(hintOf('factor:passkey')).toContain('Your passkeys above work here too.');
    expect(actionsOf('factor:passkey')).toEqual([]);
  });

  it('MV10: the phone shows its number masked; removing it takes a code sent to it', async () => {
    const server = await open((s) => {
      asks('optional')(s);
      s.phones.set(email, '+41791234567');
    });
    expect(hintOf('factor:sms')).toContain(MASKED_PHONE);
    expect(actionsOf('factor:sms')).toEqual(['change-phone', 'remove-phone']);

    await click('[data-action="remove-phone"]');
    expect(server.texts).toHaveLength(1);
    expect(text('.lead')).toContain('to remove this number');
    $<HTMLInputElement>('input[name="code"]')!.value = CODE;
    $<HTMLFormElement>('form')!.requestSubmit();
    await settle();

    expect(text('.notice')).toBe('Removed.');
    expect(server.phones.has(email)).toBe(false);
    expect(actionsOf('factor:sms')).toEqual(['add']);
  });
});

describe('using the view', () => {
  it('MV11: sections are named by their headings, rows are list items, and every button of a row says which one', async () => {
    await open((server) => {
      server.policy.password = 'optional';
      server.authenticators.add(email);
      server.linked.set(email, new Set(['email-link']));
      laptop(server);
    });

    for (const section of $$('[part="section"]')) {
      expect($(`#${section.getAttribute('aria-labelledby')}`)?.tagName).toBe('H3');
    }
    expect($$('[part="method-row"]').every((row) => row.parentElement!.matches('ul[role="list"]'))).toBe(true);
    const names = $$('.methods [part~="action"]').map((button) => button.getAttribute('aria-label') ?? button.textContent.trim());
    expect(names).toContain('Remove Email link');
    expect(new Set(names).size).toBe(names.length);
  });

  it('MV12: the focus comes back to the row that was used, but never to "Remove"', async () => {
    const server = await open();
    const focused = () => (root().activeElement as HTMLElement | null)?.closest<HTMLElement>('[data-row]')?.dataset.row;

    await click(`${rowOf('method:email-link')} [data-action="add"]`);
    expect(focused()).toBe('method:email-link');
    expect(root().activeElement!.tagName).toBe('LI');

    // Asked to sign in again, the button for it has the focus.
    server.staleSignIn = true;
    await click(`${rowOf('method:email-link')} [data-action="remove"]`);
    expect((root().activeElement as HTMLElement).dataset.action).toBe('sign-in-again');
  });

  it('MV13: in German', async () => {
    await open((server) => {
      server.policy.password = 'required';
      server.authenticators.add(email);
      server.recoveryCodes.set(email, RECOVERY_CODES.slice(0, 2));
    });
    Madauth.setLocale('de');
    await settle();

    expect(text('h2')).toBe('Anmeldung und Sicherheit');
    expect($$('h3').slice(0, 3).map((h) => h.textContent)).toEqual(['Anmeldemethoden', 'Zweite Faktoren', 'Wiederherstellung']);
    expect(statusOf('method:email-link')).toBe('Nicht eingerichtet');
    expect(text('[part="warning"]')).toContain('Nur noch 2 Wiederherstellungscodes übrig.');
  });
});

describe('Madauth.methods.overview', () => {
  it('MO1: has what the rows show, and leaves list as it was', async () => {
    await open((server) => {
      server.policy.password = 'optional';
      server.methods.sms = true;
      server.phones.set(email, '+41791234567');
      server.authenticators.add(email);
      server.recoveryCodes.set(email, [...RECOVERY_CODES]);
    });

    expect(await Madauth.methods.overview()).toMatchObject({
      isSuccess: true,
      signInMethods: [
        { method: 'password', signIn: true, canAdd: false, entries: [{ id: 'acc_password', removable: false }] },
        { method: 'email-link', signIn: true, canAdd: true, entries: [] },
        { method: 'passkey', signIn: true, canAdd: true, entries: [] },
      ],
      secondFactor: {
        status: 'enabled',
        askedBy: ['password'],
        factors: [
          { factor: 'passkey', configured: false, canAdd: true },
          { factor: 'authenticator', configured: true, entries: [{ id: 'acc_authenticator' }] },
          { factor: 'sms', configured: true, phone: MASKED_PHONE },
        ],
        preferred: null,
      },
      recovery: { codesLeft: 10 },
    });
    // The list says what the server allows to remove; the overview knows it is the last way in.
    expect(await Madauth.methods.list()).toMatchObject({ methods: [{ id: 'acc_password', removable: true }, { id: 'acc_authenticator' }] });
  });

  it('MO2: nobody signed in: no_session', async () => {
    await open((server) => {
      server.user = null;
    });
    expect(await Madauth.methods.overview()).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
  });
});

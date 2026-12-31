import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '../index.js';
import { Madauth } from '../madauth.js';
import { Password } from '../providers/password.js';
import { SERVER, ada, fakeServer, grace, resetAll, setExpiryCookie, settle } from '../test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  resetAll();
});

const support = { ...ada, claims: { roles: ['impersonate'] } };

async function signedInSupport(locale?: string) {
  const server = fakeServer();
  server.user = support;
  await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()], locale });
  const banner = document.createElement('madauth-impersonation-banner');
  document.body.append(banner);
  await settle();
  const shown = () => banner.shadowRoot!.querySelector('[part="text"]')?.textContent ?? null;
  const endButton = () => banner.shadowRoot!.querySelector<HTMLButtonElement>('button')!;
  return { server, banner, shown, endButton };
}

describe('Madauth.impersonation', () => {
  it('WI1: acts as another user and goes back', async () => {
    const { server } = await signedInSupport('de');
    const users: (string | undefined)[] = [];
    Madauth.onAuthStateChanged((user) => users.push(user?.email));

    const started = await Madauth.impersonation.start({ email: grace.email!, reason: 'Ticket 4711' });

    expect(started).toMatchObject({ isSuccess: true, notified: true, user: { email: grace.email, actor: { id: support.id } } });
    expect(server.requests.at(-1)).toMatchObject({ url: `${SERVER}/auth/impersonation/start`, body: { email: grace.email, reason: 'Ticket 4711', locale: 'de' } });
    expect(Madauth.currentUser?.actor).toEqual({ id: support.id, expiresAt: server.impersonationEnds });
    expect(await Madauth.impersonation.end()).toMatchObject({ isSuccess: true, user: { email: support.email } });
    expect(Madauth.currentUser).toEqual(support);
    expect(users).toEqual([support.email, grace.email, support.email]);
  });

  it('WI2: a refusal leaves the own session', async () => {
    const { server } = await signedInSupport();
    server.staleSignIn = true;
    expect(await Madauth.impersonation.start({ email: grace.email! })).toMatchObject({ isSuccess: false, error: { code: 'reauth_required' } });
    server.user = ada;
    expect(await Madauth.impersonation.start({ email: grace.email! })).toMatchObject({ isSuccess: false, error: { code: 'forbidden' } });
    expect(Madauth.currentUser?.email).toBe(support.email);
  });

  it('WI3: ending without an own session left signs out', async () => {
    const { server } = await signedInSupport();
    await Madauth.impersonation.start({ email: grace.email! });
    server.impersonator = undefined;
    server.user = null;
    expect(await Madauth.impersonation.end()).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
    expect(Madauth.currentUser).toBeNull();
  });

  it('WI4: once the time is over, asks the server who is signed in', async () => {
    const { server } = await signedInSupport();
    vi.useFakeTimers();
    server.impersonationEnds = Date.now() + 60_000;
    await Madauth.impersonation.start({ email: grace.email! });
    server.user = support;
    await vi.advanceTimersByTimeAsync(59_000);
    expect(Madauth.currentUser?.email).toBe(grace.email);
    await vi.advanceTimersByTimeAsync(3_000);
    expect(Madauth.currentUser?.email).toBe(support.email);
  });

  it('WI9: asks again when the server is out of reach at the end', async () => {
    const { server } = await signedInSupport();
    vi.useFakeTimers();
    server.impersonationEnds = Date.now() + 60_000;
    await Madauth.impersonation.start({ email: grace.email! });
    server.user = support;
    server.down = true;
    await vi.advanceTimersByTimeAsync(65_000);
    expect(Madauth.currentUser?.email).toBe(grace.email);
    server.down = false;
    await vi.advanceTimersByTimeAsync(11_000);
    expect(Madauth.currentUser?.email).toBe(support.email);
  });

  it('WI10: sessionReady answers false when the session goes on as the own user', async () => {
    const { server } = await signedInSupport();
    await Madauth.impersonation.start({ email: grace.email! });
    setExpiryCookie(Date.now() - 1000);
    server.user = support;
    expect(await Madauth.sessionReady()).toBe(false);
    expect(Madauth.currentUser?.email).toBe(support.email);
    expect(await Madauth.sessionReady()).toBe(true);
  });

  it('WI11: the other tabs ask for the session, too', async () => {
    const { server } = await signedInSupport();
    const otherTab = new BroadcastChannel('madauth-impersonation');
    const told = vi.fn();
    otherTab.onmessage = told;
    await Madauth.impersonation.start({ email: grace.email! });
    await expect.poll(() => told.mock.calls.length).toBe(1);
    // The other tab ends it.
    server.user = support;
    otherTab.postMessage(null);
    await expect.poll(() => Madauth.currentUser?.email).toBe(support.email);
    otherTab.close();
  });
});

describe('<madauth-impersonation-banner>', () => {
  it('WI5: shows as whom and until when, only during an impersonation, and ends it', async () => {
    const { shown, endButton } = await signedInSupport();
    expect(shown()).toBeNull();
    await Madauth.impersonation.start({ email: grace.email! });
    await settle();
    expect(shown()).toMatch(/^You are acting as grace@example\.com until \d\d:\d\d.*\.$/);
    endButton().click();
    await settle();
    expect(shown()).toBeNull();
    expect(Madauth.currentUser?.email).toBe(support.email);
  });

  it('WI6: speaks German, and says when it could not be ended', async () => {
    const { server, banner, shown, endButton } = await signedInSupport('de');
    await Madauth.impersonation.start({ email: grace.email! });
    await settle();
    expect(shown()).toMatch(/^Sie handeln als grace@example\.com bis \d\d:\d\d Uhr\.$/);
    server.down = true;
    endButton().click();
    await settle();
    expect(banner.shadowRoot!.querySelector('[role="alert"]')!.textContent).toContain('konnte nicht beendet werden');
    expect(endButton().disabled).toBe(false);
  });

  it('WI7: the session list names the impersonation instead of a device', async () => {
    const { server } = await signedInSupport();
    server.user = grace;
    server.sessions = [{ email: grace.email!, id: 'ses_i', current: false, browser: null, os: null, ip: null, signedInAt: null, amr: ['impersonation'], createdAt: 1, lastActiveAt: 1, expiresAt: 2 }];
    await Madauth.getSession();
    document.body.append(document.createElement('madauth-login'));
    void Madauth.showManageSignInMethodsDialog();
    await settle();
    const row = document.querySelector('madauth-login')!.shadowRoot!.querySelector('[data-session="ses_i"]')!;
    expect(row.querySelector('.label')!.textContent).toBe('Support access: someone is using the app as you');
    expect(row.querySelector('button')!.getAttribute('aria-label')).toBe('End the support access');
  });

  it("WI8: closes the other user's dialog when the impersonation ends", async () => {
    await signedInSupport();
    await Madauth.impersonation.start({ email: grace.email! });
    document.body.append(document.createElement('madauth-login'));
    void Madauth.showManageSignInMethodsDialog();
    await settle();
    const dialog = document.querySelector('madauth-login')!.shadowRoot!.querySelector('dialog')!;
    expect(dialog.open).toBe(true);
    await Madauth.impersonation.end();
    expect(dialog.open).toBe(false);
  });
});

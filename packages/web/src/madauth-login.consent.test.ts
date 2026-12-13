import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './index.js';
import { Madauth } from './madauth.js';
import type { MadauthLogin } from './madauth-login.js';
import { Password } from './providers/password.js';
import { SERVER, ada, fakeServer, grace, resetAll, settle } from './test-helpers.js';

let assign: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
});
afterEach(() => {
  resetAll();
  vi.restoreAllMocks();
});

function login(): MadauthLogin {
  return document.querySelector('madauth-login')!;
}

function $<T extends Element = HTMLElement>(selector: string): T | null {
  return login().shadowRoot!.querySelector<T>(selector);
}

/** The text of an element, with the whitespace of the template collapsed. */
function text(selector: string): string {
  return $(selector)!.textContent.replace(/\s+/g, ' ').trim();
}

async function click(selector: string): Promise<void> {
  const element = $<HTMLButtonElement>(selector);
  if (!element) throw new Error(`No ${selector}`);
  element.click();
  await settle();
}

const claude = { id: 'https://claude.ai/oauth/claude-code-client-metadata', name: 'Claude', host: 'claude.ai', logoUri: null };
const request = (userId: string, id = 'az_1') => ({
  id,
  userId,
  client: claude,
  redirectUri: 'https://claude.ai/api/mcp/auth_callback',
  scopes: [{ name: 'notes:read', description: 'Read your notes' }, { name: 'email', description: 'See your e-mail address' }],
  expiresAt: 1_700_000_600_000,
});

describe('<madauth-login> and a chat app’s request', () => {
  it('CD1: shows who asks with its host and what for; Allow resolves and sends the browser on', async () => {
    const server = fakeServer();
    server.user = grace;
    server.consents.push(request(grace.id));
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    const decided = vi.fn();
    document.addEventListener('madauth-consent-decided', decided);
    const result = Madauth.showConsentDialog({ id: 'az_1' });
    await settle();

    expect(text('h2')).toBe('Connect an app');
    expect(text('.lead')).toBe('Claude (claude.ai) asks to:');
    expect([...login().shadowRoot!.querySelectorAll('.consent-scopes li')].map((li) => li.textContent)).toEqual(['Read your notes', 'See your e-mail address']);
    expect(text('.hint')).toContain('connected this app yourself');
    await click('[data-action="allow"]');
    expect(server.requests.at(-1)).toMatchObject({ path: '/auth/consent/approve', body: { id: 'az_1' } });
    expect(await result).toEqual({ isSuccess: true, approved: true });
    const redirectTo = `${SERVER}/auth/oidc/authorize?client_id=${encodeURIComponent(claude.id)}`;
    expect(assign).toHaveBeenCalledExactlyOnceWith(redirectTo);
    expect(decided.mock.calls[0][0].detail).toEqual({ approved: true, client: { id: claude.id, name: 'Claude', host: 'claude.ai' }, redirectTo });
    expect(text('.lead')).toBe('Taking you back to Claude…');
    document.removeEventListener('madauth-consent-decided', decided);
  });

  it('CD2: Cancel sends the chat app its refusal; an unknown request is told, and closing fails with cancelled', async () => {
    const server = fakeServer();
    server.user = grace;
    server.consents.push(request(grace.id));
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    const denied = Madauth.showConsentDialog({ id: 'az_1' });
    await settle();
    await click('[data-action="deny"]');
    expect(await denied).toEqual({ isSuccess: true, approved: false });
    expect(assign.mock.calls[0][0]).toContain('error=access_denied');

    const unknown = Madauth.showConsentDialog({ id: 'az_1' });
    await settle();
    expect(text('.error')).toBe('This request is unknown, has expired or was answered already. Start again in the app that asked.');
    expect($('[data-action="allow"]')).toBeNull();
    await click('[data-action="cancel"]');
    expect(await unknown).toMatchObject({ isSuccess: false, error: { code: 'cancelled' } });
    expect(await Madauth.showConsentDialog({ id: '' })).toMatchObject({ isSuccess: false, error: { code: 'invalid_options' } });
  });

  it('CD3: a user who is not signed in signs in first; a sign-in too old to allow asks for a new one, then back', async () => {
    const server = fakeServer();
    server.consents.push(request(grace.id), request(ada.id, 'az_ada'));
    await Madauth.initialize({ serverUrl: SERVER, providers: [new Password()] });
    const result = Madauth.showConsentDialog({ id: 'az_1' });
    await settle();
    expect(text('h2')).toBe('Sign in');
    $<HTMLInputElement>('input[name="email"]')!.value = grace.email!;
    $<HTMLInputElement>('input[name="password"]')!.value = 'correct horse battery';
    $<HTMLFormElement>('form.signin')!.requestSubmit();
    await settle();
    expect(text('h2')).toBe('Connect an app');
    expect(text('.lead')).toBe('Claude (claude.ai) asks to:');

    server.staleSignIn = true;
    await click('[data-action="allow"]');
    expect(text('.error')).toContain('For your security, sign in again to connect this app.');
    await click('[data-action="sign-in-again"]');
    expect(text('h2')).toBe('Sign in');
    server.staleSignIn = false;
    $<HTMLInputElement>('input[name="email"]')!.value = grace.email!;
    $<HTMLInputElement>('input[name="password"]')!.value = 'correct horse battery';
    $<HTMLFormElement>('form.signin')!.requestSubmit();
    await settle();
    expect(text('h2')).toBe('Connect an app');
    await click('[data-action="allow"]');
    expect(await result).toEqual({ isSuccess: true, approved: true });
  });
});

import { beforeAll, expect, it, vi } from 'vitest';
import html from '../index.html?raw';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

// The demo as the consent page of a chat app: madAuth sent the visitor here with the request's id, and they are
// signed in already.
const requests: { key: string; body?: unknown }[] = [];
vi.stubGlobal(
  'fetch',
  vi.fn(async (input: string, init: RequestInit = {}) => {
    const key = `${init.method ?? 'GET'} ${new URL(input).pathname}`;
    requests.push({ key, body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined });
    switch (key) {
      case 'GET /auth/config':
        return json({ google: null, password: { minLength: 8, secondFactor: 'none' }, authenticator: { signIn: false, signUp: false }, email: { verification: true } });
      case 'GET /auth/session':
        return json({ user: { id: 'usr_1', email: 'ada@example.com', amr: ['pwd'] } });
      case 'POST /auth/consent/lookup':
        return json({
          id: 'az_1',
          client: { id: 'https://chatgpt.com/oauth/client.json', name: 'ChatGPT', host: 'chatgpt.com', logoUri: null },
          redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect',
          scopes: [{ name: 'openid', description: 'Know who you are' }, { name: 'notes:read', description: 'Read your notes' }],
          expiresAt: Date.now() + 600_000,
        });
      case 'POST /auth/consent/approve':
        return json({ error: 'reauth_required', message: 'Please sign in again.' }, 401);
      case 'GET /auth/connections':
        return json({ connections: [{ id: 'con_1', clientId: 'https://claude.ai/x', name: 'Claude', host: 'claude.ai', scopes: ['openid'], createdAt: 1, lastUsedAt: 2 }] });
    }
    return json({}, 404);
  }),
);

beforeAll(async () => {
  history.replaceState(null, '', '/?madauth_consent=az_1');
  document.cookie = `madauth_session_expires=${Math.floor(Date.now() / 1000) + 600}; path=/`;
  const template = document.createElement('template');
  template.innerHTML = html;
  template.content.querySelectorAll('script, link').forEach((el) => el.remove());
  document.body.replaceChildren(template.content);
  await import('./main.js');
});

/** An element in madAuth's dialog. */
const inDialog = (selector: string) => document.querySelector('madauth-login')?.shadowRoot?.querySelector<HTMLElement>(selector);
const textIn = (selector: string) => inDialog(selector)?.textContent?.replace(/\s+/g, ' ').trim();

it('opens the dialog on what the chat app asks for, with its host, and lists the connected chat apps', async () => {
  await expect.poll(() => textIn('.lead')).toBe('ChatGPT (chatgpt.com) asks to:');
  expect([...inDialog('.consent-scopes')!.querySelectorAll('li')].map((li) => li.textContent)).toEqual(['Know who you are', 'Read your notes']);
  await expect.poll(() => document.querySelector('#connections-list li')?.textContent).toContain('Claude (claude.ai)');
  expect(document.querySelector('#mcp-url')?.textContent).toBe('http://localhost:3000/mcp');
});

it('answers Allow, and an old sign-in asks for a new one', async () => {
  inDialog('[data-action="allow"]')!.click();
  await expect.poll(() => requests.find((r) => r.key === 'POST /auth/consent/approve')?.body).toEqual({ id: 'az_1' });
  await expect.poll(() => textIn('.error')).toContain('sign in again to connect this app');
  expect(inDialog('[data-action="sign-in-again"]')).toBeTruthy();
});

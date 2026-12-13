import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Madauth } from '../madauth.js';
import { SERVER, ada, fakeServer, grace, resetAll } from '../test-helpers.js';

beforeEach(() => {
  resetAll();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(resetAll);

const chatgpt = { id: 'https://chatgpt.com/oauth/client.json', name: 'ChatGPT', host: 'chatgpt.com', logoUri: null };
const request = (userId: string, id = 'az_1') => ({
  id,
  userId,
  client: chatgpt,
  redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect',
  scopes: [{ name: 'openid', description: 'Know who you are' }, { name: 'matches:read', description: 'Read your matches' }],
  expiresAt: 1_700_000_600_000,
});

describe('Madauth.consent', () => {
  it('CW1: reads a chat app’s request for the consent page, and answers it once with where the browser goes next', async () => {
    const server = fakeServer();
    server.user = grace;
    server.consents.push(request(grace.id), request(grace.id, 'az_2'));
    await Madauth.initialize({ serverUrl: SERVER, providers: [] });

    const { userId: _, ...expected } = request(grace.id);
    expect(await Madauth.consent.lookup('az_1')).toEqual({ isSuccess: true, ...expected });
    expect(server.requests.at(-1)).toMatchObject({ method: 'POST', path: '/auth/consent/lookup', body: { id: 'az_1' } });
    expect(await Madauth.consent.approve('az_1')).toEqual({ isSuccess: true, redirectTo: `${SERVER}/auth/oidc/authorize?client_id=${encodeURIComponent(chatgpt.id)}` });
    expect(await Madauth.consent.approve('az_1')).toMatchObject({ isSuccess: false, error: { code: 'consent_not_found' } });
    const denied = await Madauth.consent.deny('az_2');
    expect(denied.isSuccess && denied.redirectTo).toContain('error=access_denied');
  });

  it('CW2: fails with no_session, consent_not_found for another user’s request, and reauth_required', async () => {
    const server = fakeServer();
    server.consents.push(request(ada.id));
    await Madauth.initialize({ serverUrl: SERVER, providers: [] });
    expect(await Madauth.consent.lookup('az_1')).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
    server.user = grace;
    expect(await Madauth.consent.lookup('az_1')).toMatchObject({ isSuccess: false, error: { code: 'consent_not_found' } });
    server.consents.push(request(grace.id, 'az_g'));
    server.staleSignIn = true;
    expect(await Madauth.consent.approve('az_g')).toMatchObject({ isSuccess: false, error: { code: 'reauth_required' } });
  });
});

describe('Madauth.connections', () => {
  it('CW3: lists the user’s connected chat apps and disconnects one', async () => {
    const server = fakeServer();
    server.user = grace;
    server.connections.push(
      { id: 'con_1', userId: grace.id, clientId: chatgpt.id, name: 'ChatGPT', host: 'chatgpt.com', scopes: ['openid'], createdAt: 1, lastUsedAt: 2 },
      { id: 'con_ada', userId: ada.id, clientId: chatgpt.id, name: 'ChatGPT', host: 'chatgpt.com', scopes: ['openid'], createdAt: 1, lastUsedAt: 2 },
    );
    await Madauth.initialize({ serverUrl: SERVER, providers: [] });
    expect(await Madauth.connections.list()).toEqual({ isSuccess: true, connections: [{ id: 'con_1', clientId: chatgpt.id, name: 'ChatGPT', host: 'chatgpt.com', scopes: ['openid'], createdAt: 1, lastUsedAt: 2 }] });
    expect(await Madauth.connections.revoke('con_1')).toEqual({ isSuccess: true });
    expect(server.requests.at(-1)).toMatchObject({ method: 'POST', path: '/auth/connections/revoke', body: { id: 'con_1' } });
    expect(await Madauth.connections.revoke('con_1')).toMatchObject({ isSuccess: false, error: { code: 'connection_not_found' } });
    server.user = null;
    expect(await Madauth.connections.list()).toMatchObject({ isSuccess: false, error: { code: 'no_session' } });
  });
});

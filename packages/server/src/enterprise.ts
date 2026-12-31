// Enterprise connections: a company's own identity provider, trusted for the company's e-mail domains and nothing else.
// A connection is a stored provider with `domains` (see providers.ts), today of the kind `oidc`; another protocol (SAML)
// would be another kind with the same two fields, `domains` and `signUp`, and use this module as it is. See "Enterprise
// connections" in docs/server.md and docs/enterprise-security.md.
import { domainToUnicode } from 'node:url';
import type { JWTPayload } from 'jose';
import { normalizeEmail } from './password.js';
import type { StoredProvider } from './providers.js';

/** A provider that is a connection: it has the domains it is trusted for. */
export type Connection = StoredProvider & { domains: string[] };

export const isConnection = (provider: StoredProvider): provider is Connection => provider.domains !== undefined;

/** How many domains a connection has at most, and how long they are all together: a `provider.*` webhook call names them (see webhook-size.test.ts). */
export const MAX_DOMAINS = 20;
export const MAX_DOMAINS_LENGTH = 512;

/** A domain of at least two labels in its ASCII form, whose last label isn't a number (an IP address). */
const ASCII_DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?!\d+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * A domain in the one form domains are compared in: lower case, an international one in Punycode (`münchen.example` →
 * `xn--mnchen-3ya.example`), as `URL` reads a host. Null if it is none.
 */
export function normalizeDomain(value: string): string | null {
  // Only what can't end or escape a URL's host: the rest of the URL would be dropped without a word.
  if (!value || /[\s/\\:?#@%[\]]/.test(value) || !URL.canParse(`http://${value}`)) return null;
  const host = new URL(`http://${value}`).hostname;
  return ASCII_DOMAIN.test(host) ? host : null;
}

/** The domain of an e-mail address, normalized; null if it has none. */
export function emailDomain(email: string): string | null {
  const parts = email.trim().split('@');
  return parts.length === 2 && parts[0] ? normalizeDomain(parts[1]!) : null;
}

/**
 * The forms a user's address may be stored in, all of them the same inbox: as it is spelled, and with its domain in
 * Punycode and in Unicode. The identity provider may spell an international domain another way than the user did.
 */
export function addressForms(email: string): string[] {
  const given = normalizeEmail(email);
  const domain = emailDomain(given);
  if (domain === null) return [given];
  const local = given.slice(0, given.indexOf('@'));
  return [...new Set([given, `${local}@${domain}`, `${local}@${domainToUnicode(domain)}`])];
}

/** Whether the address is in one of the domains, exactly: a subdomain counts only when it is registered itself. */
export function inDomains(email: string, domains: readonly string[]): boolean {
  const domain = emailDomain(email);
  return domain !== null && domains.includes(domain);
}

/** The connection among `providers` that has the domain of `email`; no two have the same. */
export function connectionFor(providers: readonly StoredProvider[], email: string): Connection | undefined {
  return providers.filter(isConnection).find((provider) => inDomains(email, provider.domains));
}

/**
 * Mail services where anyone gets an address: nobody's company domain, so a connection for one would hand every user
 * with such an address to one identity provider. The best known only; the operator answers for the domains they register.
 */
const PUBLIC_MAIL_DOMAINS: ReadonlySet<string> = new Set(
  (
    'gmail.com googlemail.com outlook.com outlook.de outlook.fr hotmail.com hotmail.co.uk hotmail.de hotmail.fr hotmail.it live.com live.de live.co.uk msn.com ' +
    'yahoo.com yahoo.co.uk yahoo.co.jp yahoo.co.in yahoo.de yahoo.fr yahoo.es yahoo.it yahoo.com.br ymail.com rocketmail.com aol.com icloud.com me.com mac.com ' +
    'gmx.de gmx.net gmx.at gmx.ch gmx.com web.de t-online.de freenet.de posteo.de mailbox.org mail.com email.com proton.me protonmail.com pm.me ' +
    'tutanota.com tuta.com fastmail.com hey.com zoho.com mail.ru yandex.ru yandex.com qq.com 163.com 126.com sina.com foxmail.com naver.com daum.net ' +
    'orange.fr wanadoo.fr free.fr laposte.net sfr.fr libero.it virgilio.it bluewin.ch btinternet.com comcast.net verizon.net att.net sbcglobal.net cox.net ' +
    'rediffmail.com uol.com.br bol.com.br seznam.cz wp.pl o2.pl onet.pl interia.pl duck.com mailinator.com'
  ).split(' '),
);

/** The domains an admin sends, separated by spaces or commas, or as an array: normalized and each once; or what is wrong with them. */
export function parseDomains(value: unknown): { domains: string[] } | { problem: string } {
  const given = Array.isArray(value) ? value : typeof value === 'string' ? value.split(/[\s,]+/).filter(Boolean) : null;
  if (!given?.length || !given.every((domain) => typeof domain === 'string')) return { problem: 'domains must be one or more e-mail domains, separated by spaces, e.g. "acme.com acme.de".' };
  const normalized = (given as string[]).map((domain) => ({ domain, ascii: normalizeDomain(domain) }));
  const wrong = normalized.find(({ ascii }) => ascii === null);
  if (wrong) return { problem: `"${wrong.domain}" is no e-mail domain: give what follows the "@", e.g. "acme.com".` };
  const domains = [...new Set(normalized.map(({ ascii }) => ascii!))];
  const everyones = domains.find((domain) => PUBLIC_MAIL_DOMAINS.has(domain));
  if (everyones) return { problem: `"${everyones}" is a public mail service, where anyone gets an address: a connection can only have a company's own domains.` };
  if (domains.length > MAX_DOMAINS || domains.join(' ').length > MAX_DOMAINS_LENGTH) return { problem: `A connection has at most ${MAX_DOMAINS} domains, ${MAX_DOMAINS_LENGTH} characters in all.` };
  return { domains };
}

/** Where Microsoft Entra issues ID tokens: the first part of the issuer's path is the tenant. */
const ENTRA_HOSTS = ['login.microsoftonline.com', 'login.microsoftonline.us', 'login.partner.microsoftonline.cn', 'login.chinacloudapi.cn', 'login.microsoft.com', 'login.windows.net', 'sts.windows.net'];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The tenant that holds everyone's personal Microsoft accounts. */
const CONSUMER_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';
/** Issuers of accounts that anyone makes, whatever address they say they have (the presets' are refused by `publicIssuerOf`). */
const PUBLIC_ISSUER_HOSTS = ['appleid.apple.com', 'account.apple.com', 'www.facebook.com', 'limited.facebook.com', 'login.live.com', 'login.salesforce.com'];

const GOOGLE_ISSUER_HOST = 'accounts.google.com';

/**
 * Why `issuer` can't be a company's identity provider; null if nothing speaks against it. Microsoft Entra must be one
 * tenant's issuer: with the shared ones, any tenant's admin could give their users the company's addresses ("nOAuth").
 */
export function connectionIssuerProblem(issuer: string): string | null {
  const url = new URL(issuer);
  // A trailing dot names the same host.
  const host = url.hostname.replace(/\.$/, '');
  if (ENTRA_HOSTS.includes(host)) {
    const tenant = url.pathname.split('/')[1] ?? '';
    return GUID.test(tenant) && tenant.toLowerCase() !== CONSUMER_TENANT ? null : `A connection to Microsoft Entra needs the issuer of the company's own tenant, e.g. "https://login.microsoftonline.com/<tenant id>/v2.0".`;
  }
  return PUBLIC_ISSUER_HOSTS.includes(host) ? `Anyone can make an account at ${host}, so it can't vouch for a company's addresses.` : null;
}

/**
 * Whether the identity provider's own claims speak against the address, although its domain is the connection's.
 * Google signs up anyone with any address, so only an account of the company's Workspace counts (`hd`); Microsoft
 * Entra says `xms_edov: false` (an optional claim) for an address whose domain the tenant has not verified.
 */
export function addressDisowned(connection: Connection, claims: JWTPayload): boolean {
  if (new URL(connection.issuer!).hostname === GOOGLE_ISSUER_HOST) return typeof claims.hd !== 'string' || !connection.domains.includes(normalizeDomain(claims.hd) ?? '');
  return claims.xms_edov !== undefined && ![true, 'true', 1, '1'].includes(claims.xms_edov as string);
}

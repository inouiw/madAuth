// `<madauth-impersonation-banner>`: says that the session is an impersonation, as whom and until when, with a button
// that ends it. Shows nothing in every other session, so a page can always have it.
import { LitElement, css, html, nothing } from 'lit';
import { Madauth, currentLocale, onLocaleChanged } from './madauth.js';
import type { MadauthUser } from './result.js';
import { languageOf } from './strings-core.js';
import { stringsFor } from './strings.js';

export class MadauthImpersonationBanner extends LitElement {
  static override properties = { user: { state: true }, busy: { state: true }, failed: { state: true } };

  declare private user: MadauthUser | null;
  declare private busy: boolean;
  declare private failed: boolean;
  private unsubscribe: (() => void)[] = [];

  constructor() {
    super();
    this.user = null;
    this.busy = false;
    this.failed = false;
  }

  override connectedCallback(): void {
    super.connectedCallback();
    const show = (user: MadauthUser | null) => {
      this.user = user;
      this.failed = false;
    };
    show(Madauth.currentUser);
    this.unsubscribe = [Madauth.onAuthStateChanged(show), onLocaleChanged(() => this.requestUpdate())];
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    for (const unsubscribe of this.unsubscribe) unsubscribe();
  }

  private async end(): Promise<void> {
    this.busy = true;
    const result = await Madauth.impersonation.end();
    this.busy = false;
    // Without a session, the banner is gone; the page shows that nobody is signed in.
    this.failed = !result.isSuccess && result.error.code !== 'no_session';
  }

  override render() {
    const { user } = this;
    if (!user?.actor) return nothing;
    const locale = currentLocale();
    const s = stringsFor(locale).impersonation;
    const until = user.actor.expiresAt ? new Date(user.actor.expiresAt).toLocaleTimeString(languageOf(locale), { hour: '2-digit', minute: '2-digit' }) : undefined;
    return html`
      <div class="banner" part="banner" role="region" aria-label=${s.label} lang=${languageOf(locale)}>
        <span part="text">${s.actingAs(user.email ?? user.name ?? user.id, until)}</span>
        <button part="button" type="button" ?disabled=${this.busy} @click=${this.end}>${s.end}</button>
        ${this.failed ? html`<span part="error" role="alert">${s.failed}</span>` : nothing}
      </div>
    `;
  }

  static override styles = css`
    .banner {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 8px 16px;
      padding: 8px 16px;
      color: #17181a;
      background: #ffd451;
      font: 500 0.9375rem/1.4 var(--madauth-font, 'Public Sans Variable', 'Public Sans', system-ui, sans-serif);
      overflow-wrap: anywhere;
    }
    button {
      padding: 4px 12px;
      border: 1px solid currentColor;
      border-radius: 6px;
      color: inherit;
      background: transparent;
      font: inherit;
      cursor: pointer;
    }
    button:hover {
      background: rgb(23 24 26 / 0.1);
    }
    button:focus-visible {
      outline: 2px solid currentColor;
      outline-offset: 2px;
    }
    button:disabled {
      opacity: 0.6;
      cursor: default;
    }
  `;
}

declare global {
  interface HTMLElementTagNameMap {
    'madauth-impersonation-banner': MadauthImpersonationBanner;
  }
}

// The signed-in user's sign-in methods as the dialog shows them: the sections "Sign-in methods", "Second factors",
// "Recovery" and "Sessions", each with a row per method whether the user has it or not. A function of what it shows
// and what its buttons do, so that another element could draw the same view.
import { css, html, nothing, type TemplateResult } from 'lit';
import { live } from 'lit/directives/live.js';
import { infoIcon, recoveryIcon, rowIcons, signInIcon, smsIcon } from './icons.js';
import { isBuiltInMethodId, type LoginMethodId } from './methods.js';
import type { RedirectButtonStyle } from './providers/redirect.js';
import type { SecondFactor } from './result.js';
import type { SecondFactorOverview, SignInMethodInfo, SignInMethodOverview, SignInMethodsOverview } from './scopes/methods.js';
import type { SessionInfo } from './scopes/sessions.js';
import type { Strings } from './strings.js';

/** From this many recovery codes left, the view says to get new ones. */
const FEW_RECOVERY_CODES = 3;

export interface MethodsViewActions {
  changeEmail(): void;
  /** Adds a method, or a second factor. */
  add(method: LoginMethodId | SecondFactor): void;
  /** Starts a provider's redirect that adds it. */
  connect(method: LoginMethodId): void;
  changePassword(): void;
  manageApp(): void;
  changePhone(): void;
  removePhone(): void;
  remove(entry: SignInMethodInfo): void;
  newRecoveryCodes(): void;
  prefer(factor: SecondFactor): void;
  endSession(session: SessionInfo): void;
  endOtherSessions(): void;
  /** A control of the row `row` (its `data-row`) was used: the focus comes back to it. */
  used(row: string | undefined): void;
}

export interface MethodsViewState {
  strings: Strings;
  /** The user's address, and whether they can change it here. */
  address?: string | null;
  addressChangeable: boolean;
  /** Undefined while it loads. */
  overview?: SignInMethodsOverview;
  sessions?: SessionInfo[];
  /** A request is running: the buttons are disabled. */
  busy: boolean;
  /** Whether the page has the password's calls, and the server the app's: without them there is nothing to change. */
  passwordChangeable: boolean;
  appManageable: boolean;
  /** A method inside a sentence, e.g. "a password", or a provider's name. */
  nameOf(method: LoginMethodId): string;
  brandOf(method: LoginMethodId): RedirectButtonStyle | undefined;
  /** Whether a provider is connected with its own button (Google's, with `GoogleFedcm`), which goes into a slot. */
  hasOwnButton(method: LoginMethodId): boolean;
  /** Dates in the user's language. */
  date(ms: number): string;
  dateTime(ms: number): string;
  actions: MethodsViewActions;
}

interface Row {
  id: string;
  method?: LoginMethodId;
  factor?: SecondFactor;
  icon: unknown;
  label: string;
  /** Whether the user has it; left out for a row without a status. */
  configured?: boolean;
  hint?: unknown;
  actions?: unknown;
  below?: unknown;
}

/** A provider's mark on its button's colours, or the icon of one of madAuth's own methods. */
function iconOf(method: LoginMethodId, brand: RedirectButtonStyle | undefined): unknown {
  if (!brand) return rowIcons[method] ?? signInIcon;
  const { light, dark } = brand.colors;
  const both = (key: 'background' | 'color' | 'border') => `light-dark(${light[key]}, ${dark[key]})`;
  // As properties: a page's Content-Security-Policy may refuse style attributes.
  return html`<span class="mark" .style=${`background:${both('background')};color:${both('color')};border-color:${both('border')}`} .innerHTML=${brand.logo}></span>`;
}

export function renderMethodsView(state: MethodsViewState): TemplateResult {
  const { strings: s, overview, busy, actions } = state;
  const v = s.methodsView;

  const action = (name: string, text: string, label: string | undefined, onClick: () => void, add?: string) => html`
    <button class="link action" part="link action" type="button" data-action=${name} data-add=${add ?? nothing} aria-label=${label ?? nothing}
      ?disabled=${busy} @click=${onClick}>${text}</button>
  `;
  const row = ({ id, method, factor, icon, label, configured, hint, actions: buttons, below }: Row) => html`
    <li class="method" part="method-row" tabindex="-1" data-row=${id} data-method=${method ?? nothing} data-factor=${factor ?? nothing} data-configured=${configured ?? nothing}>
      ${icon}
      <div class="method-text">
        <span class="title">
          <span class="label">${label}</span>
          ${configured === undefined ? null : status(configured ? 'configured' : 'off', configured ? v.configured : v.notSetUp)}
        </span>
        ${hint ? html`<span class="hint">${hint}</span>` : null}
      </div>
      ${buttons ? html`<div class="actions">${buttons}</div>` : null}
      ${below}
    </li>
  `;
  const status = (value: string, text: string) => html`<span class="status" part="status" data-status=${value}>${text}</span>`;
  const section = (id: string, heading: string, content: unknown, badge?: unknown) => html`
    <section part="section" class=${id} data-section=${id} aria-labelledby=${`section-${id}`}>
      <div class="section-title"><h3 part="section-heading" id=${`section-${id}`}>${heading}</h3>${badge}</div>
      ${content}
    </section>
  `;
  const rows = (items: unknown) => html`<ul class="method-list" role="list">${items}</ul>`;

  const remove = (entry: SignInMethodInfo, label: string) => (entry.removable ? action('remove', v.remove, v.removeLabel(label), () => actions.remove(entry)) : null);
  const add = (method: LoginMethodId | SecondFactor, label: string) => action('add', v.add, v.addLabel(label), () => actions.add(method), method);

  /** The user's passkeys under their row: the name, the last use, "Remove". */
  const passkeys = (entries: SignInMethodInfo[]) =>
    entries.length
      ? html`
          <ul class="entries" role="list">
            ${entries.map((entry) => {
              const label = entry.name || v.factors.passkey;
              return html`
                <li data-passkey=${entry.id}>
                  <div class="method-text">
                    <span class="label">${label}</span>
                    <span class="hint">${entry.lastUsedAt ? v.lastUsed(state.date(entry.lastUsedAt)) : v.neverUsed}</span>
                  </div>
                  ${remove(entry, label)}
                </li>
              `;
            })}
          </ul>
        `
      : null;

  const manageApp = () => (state.appManageable ? action('manage-app', v.manage, v.manageLabel(v.labels.authenticator), actions.manageApp) : null);

  const methodRow = ({ method, name, signIn, canAdd, entries }: SignInMethodOverview) => {
    const builtIn = isBuiltInMethodId(method) ? method : undefined;
    const label = name ?? (builtIn ? v.labels[builtIn] : method);
    const isProvider = !builtIn || builtIn === 'google' || builtIn === 'github';
    const [entry] = entries;
    // A provider's button of its own goes into the slot, see syncButtons in madauth-login.ts.
    const connect = !canAdd
      ? null
      : !isProvider
        ? add(method, label)
        : state.hasOwnButton(method)
          ? html`<div class="button-slot ${method}-slot" data-button=${method} data-purpose="link" title=${s.connect(label)}></div>`
          : action('connect', v.connect, s.connect(label), () => actions.connect(method), method);
    const description = entry?.email ?? (builtIn ? s.methods[builtIn].description : s.useAccount(label));
    return row({
      id: `method:${method}`,
      method,
      icon: iconOf(method, state.brandOf(method)),
      label,
      configured: entries.length > 0,
      hint: signIn ? description : v.noSignIn,
      actions: [
        connect,
        entry && method === 'password' && state.passwordChangeable ? action('change-password', v.change, v.changeLabel(label), actions.changePassword) : null,
        entry && method === 'authenticator' ? manageApp() : null,
        entry && method !== 'passkey' ? remove(entry, label) : null,
      ],
      below: method === 'passkey' ? passkeys(entries) : null,
    });
  };

  const factorRow = ({ factor, configured, canAdd, entries, phone }: SecondFactorOverview, above: boolean) => {
    const label = v.factors[factor];
    const has = configured || entries.length > 0;
    return row({
      id: `factor:${factor}`,
      factor,
      icon: factor === 'sms' ? smsIcon : rowIcons[factor],
      label,
      configured,
      hint: [v.factorHints[factor], phone ? v.phone(phone) : undefined, above ? (factor === 'passkey' && configured ? v.passkeysAbove : undefined) : has && factor !== 'sms' ? v.secondFactorOnly : undefined]
        .filter(Boolean)
        .join(' '),
      actions:
        factor === 'sms' && configured
          ? [action('change-phone', v.change, v.changeLabel(label), actions.changePhone), action('remove-phone', v.remove, v.removeLabel(label), actions.removePhone)]
          : factor === 'authenticator' && has
            ? manageApp()
            : // The passkeys listed above have their button there.
              canAdd && !(has && above)
              ? add(factor, label)
              : null,
      below: factor === 'passkey' && !above ? passkeys(entries) : null,
    });
  };

  const secondFactors = ({ secondFactor, signInMethods }: SignInMethodsOverview) => {
    if (!secondFactor) return null;
    const { factors, preferred, askedBy, status: state_ } = secondFactor;
    const mine = factors.filter((f) => f.configured).map((f) => f.factor);
    const names = askedBy.map(state.nameOf).join(s.orList);
    return section(
      'second-factors',
      v.secondFactors,
      html`
        <p class="hint">${state_ === 'off' ? v.asksOnceSetUp(names) : v.asks(names)}</p>
        ${rows(factors.map((f) => factorRow(f, signInMethods.some((m) => m.method === f.factor))))}
        ${mine.length > 1
          ? html`
              <div class="field preferred-factor" data-row="preferred">
                <label for="preferred-factor">${v.askFirst}</label>
                <!-- "live": the user's choice is in the DOM, and what is stored is shown again when it can't be saved. -->
                <select part="input" id="preferred-factor" name="preferredFactor" ?disabled=${busy} @change=${(e: Event) => actions.prefer((e.target as HTMLSelectElement).value as SecondFactor)}>
                  ${mine.map((factor) => html`<option value=${factor} .selected=${live(factor === (preferred ?? mine[0]))}>${v.factors[factor]}</option>`)}
                </select>
                <p class="hint">${v.askFirstHint}</p>
              </div>
            `
          : null}
      `,
      status(state_, v.factorStatus[state_]),
    );
  };

  const recovery = ({ codesLeft }: { codesLeft: number | null }) =>
    section(
      'recovery',
      v.recovery,
      rows(
        row({
          id: 'recovery',
          icon: recoveryIcon,
          label: v.recoveryCodes,
          hint: html`${v.recoveryHint} ${codesLeft !== null && codesLeft > FEW_RECOVERY_CODES ? html`<span data-codes-left=${codesLeft}>${v.codesLeft(codesLeft)}</span>` : null}`,
          actions: action('new-codes', v.newCodes, undefined, actions.newRecoveryCodes),
          below:
            codesLeft !== null && codesLeft <= FEW_RECOVERY_CODES
              ? html`<p class="notice" part="warning" data-codes-left=${codesLeft}>${infoIcon}<span>${v.fewCodesLeft(codesLeft)}</span></p>`
              : null,
        }),
      ),
    );

  const sessions = (list: SessionInfo[]) =>
    section(
      'sessions',
      v.sessions.heading,
      html`
        <p class="hint">${v.sessions.lead}</p>
        ${rows(
          list.map((session) => {
            const impersonation = session.amr.includes('impersonation');
            const device = impersonation ? v.sessions.impersonation : v.sessions.device(session.browser, session.os);
            const details = [session.current ? v.sessions.current : undefined, session.ip ?? undefined, v.sessions.lastActive(state.dateTime(session.lastActiveAt))].filter(Boolean);
            return html`
              <li class="method session" part="session" tabindex="-1" data-row=${`session:${session.id}`} data-session=${session.id} ?data-current=${session.current}>
                <div class="method-text">
                  <span class="label">${device}</span>
                  <span class="hint">${details.join(' · ')}</span>
                </div>
                ${session.current ? null : html`<div class="actions">${action('end-session', v.sessions.end, impersonation ? v.sessions.endImpersonation : v.sessions.endLabel(device), () => actions.endSession(session))}</div>`}
              </li>
            `;
          }),
        )}
        ${list.filter((session) => !session.current).length > 1
          ? html`<p class="links" data-row="sessions">
              <button class="link" part="link" type="button" data-action="end-other-sessions" ?disabled=${busy} @click=${actions.endOtherSessions}>${v.sessions.endOthers}</button>
            </p>`
          : null}
      `,
    );

  const used = (e: Event) => actions.used((e.target as Element).closest<HTMLElement>('[data-row]')?.dataset.row);
  return html`
    <div class="methods" @click=${used} @change=${used}>
      ${section(
        'sign-in-methods',
        v.signInMethods,
        html`
          <p class="hint">${v.lead}</p>
          ${rows(html`
            ${state.address
              ? row({
                  id: 'address',
                  icon: rowIcons['email-link'],
                  label: v.address,
                  hint: state.address,
                  actions: state.addressChangeable ? action('change-email', v.change, v.changeLabel(v.address), actions.changeEmail) : null,
                })
              : null}
            ${overview?.signInMethods.map(methodRow)}
          `)}
          ${overview ? null : html`<p class="hint" role="status">${v.loading}</p>`}
        `,
      )}
      ${overview ? secondFactors(overview) : null}
      ${overview?.recovery ? recovery(overview.recovery) : null}
      ${overview && state.sessions?.length ? sessions(state.sessions) : null}
    </div>
  `;
}

export const methodsViewStyles = css`
  .methods {
    display: grid;
    gap: 28px;
  }
  .methods section {
    display: grid;
    gap: 10px;
  }
  .section-title,
  .title {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 8px;
  }
  .section-title h3 {
    font-size: 1rem;
    font-weight: 600;
    line-height: 24px;
    color: var(--_text);
  }
  .method {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    min-height: calc(var(--_control-height) + 4px);
    box-sizing: border-box;
    padding: 10px 12px 10px 14px;
  }
  .method:focus-visible {
    outline: 2px solid var(--_text);
    outline-offset: -2px;
    border-radius: var(--_control-radius);
  }
  /* The icons take the room of a passkey's two, so the labels line up in every section. */
  .method > .icon,
  .method > .mark {
    margin-inline-end: calc(var(--_icon-size) + var(--_icon-gap));
  }
  .method > .icon,
  .method > .icons {
    color: var(--_muted);
  }
  .mark {
    display: grid;
    flex: none;
    place-items: center;
    width: 24px;
    height: 24px;
    margin-block: -3px;
    margin-inline-start: -3px;
    box-sizing: border-box;
    border: 1px solid;
    border-radius: 6px;
  }
  .method > .mark {
    margin-inline-end: calc(var(--_icon-size) + var(--_icon-gap) - 3px);
  }
  .mark svg {
    width: 14px;
    height: 14px;
  }
  .method-text {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .methods .label {
    font-weight: 500;
  }
  .status {
    padding: 0 8px;
    font-size: 0.75rem;
    font-weight: 500;
    line-height: 18px;
    border: 1px solid var(--_line);
    border-radius: 999px;
    color: var(--_muted);
  }
  .status:not([data-status='off']) {
    border-color: currentColor;
    color: light-dark(#1a7f37, #56d364);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .actions:not(:has(*)) {
    display: none;
  }
  .actions .button-slot {
    width: 200px;
  }
  .action {
    margin: 0;
    padding: 5px 12px;
    font-weight: 500;
    text-decoration: none;
    border: 1px solid var(--_button-border);
    border-radius: min(8px, var(--_control-radius));
    color: var(--_text);
    background: var(--_button-bg);
  }
  .action:hover:not(:disabled) {
    background: var(--_hover);
  }
  .entries {
    flex-basis: 100%;
    margin-inline-start: calc(2 * var(--_icon-size) + var(--_icon-gap) + 12px);
    border: none;
    border-top: 1px solid var(--_line);
    border-radius: 0;
  }
  .entries li {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 0;
  }
  .entries li:last-child {
    padding-bottom: 0;
  }
  .method > .notice {
    flex-basis: 100%;
  }

  @media (max-width: 480px) {
    .method:not(.session) > .actions {
      flex-basis: 100%;
      margin-inline-start: calc(2 * var(--_icon-size) + var(--_icon-gap) + 12px);
    }
    /* The text keeps the first line to itself, next to the icon. */
    .method:not(.session) > .method-text {
      flex-basis: calc(100% - 2 * var(--_icon-size) - var(--_icon-gap) - 12px);
    }
    .action {
      padding-block: 8px;
    }
  }
`;

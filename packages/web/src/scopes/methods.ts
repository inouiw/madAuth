import type { LoginMethodId } from '../methods.js';
import type { SecondFactorPolicy } from '../providers/provider.js';
import { SECOND_FACTORS, isSecondFactor, ok, type Result, type SecondFactor } from '../result.js';
import { webauthnSupported } from '../webauthn.js';
import { serverCalls, type Core } from './core.js';
import { secondFactorPolicies } from './second-factor.js';

/** A sign-in method of the signed-in user, as `Madauth.methods.list` returns it. */
export interface SignInMethodInfo {
  /** The id (`acc_…`) that {@link MethodsApi.remove} takes. */
  id: string;
  method: LoginMethodId;
  /** Whether it signs the user in on its own right now: the server allows it as a sign-in method. */
  signIn: boolean;
  /** Whether {@link MethodsApi.remove} removes it; the authenticator app takes a code (`Madauth.authenticator.remove`). */
  removable: boolean;
  /** When it was added, in milliseconds since 1970. */
  createdAt: number;
  /** Google and GitHub: the provider's address at the last sign-in. */
  email?: string;
  /** A passkey: its name, and when it last signed in (0: never). */
  name?: string;
  lastUsedAt?: number;
  /** An enterprise connection: its name, and whether signing in with it asks for a second factor. */
  connection?: { name: string; secondFactor: SecondFactorPolicy };
}

/** What `Madauth.methods.list` resolves to. */
export interface SignInMethods {
  methods: SignInMethodInfo[];
  /**
   * The second factors the user has that are on, in the order a sign-in asks for them: the preferred one first,
   * then a passkey, the app, SMS. Empty with a server before madAuth 0.7.
   */
  secondFactors: SecondFactor[];
  /** The one a sign-in asks for first, set with `Madauth.secondFactor.setPreferred`; null for the usual order. */
  preferredSecondFactor: SecondFactor | null;
}

/** A sign-in method in {@link SignInMethodsOverview}, whether the user has it or not. */
export interface SignInMethodOverview {
  method: LoginMethodId;
  /** A sign-in provider's name, as an admin gave it. */
  name?: string;
  /** Whether it signs in on its own here; false for one the user has that no longer does. */
  signIn: boolean;
  /** Whether the user can add it, or another passkey, here. */
  canAdd: boolean;
  /** What the user has of it: several passkeys, one of every other method, or none. The last way to sign in is not `removable`. */
  entries: SignInMethodInfo[];
}

/** A second factor in {@link SignInMethodsOverview}, whether the user has it or not. */
export interface SecondFactorOverview {
  factor: SecondFactor;
  /** Whether a sign-in can ask the user for it. */
  configured: boolean;
  /** Whether it can be set up here: a passkey needs a browser that has them. */
  canAdd: boolean;
  /** The user's passkeys, or their authenticator app, as `list` has them; empty for `sms`. */
  entries: SignInMethodInfo[];
  /** `sms`: the user's phone number, masked. */
  phone?: string;
}

/** What `Madauth.methods.overview` resolves to: all it takes to draw the methods dialog. */
export interface SignInMethodsOverview {
  /**
   * The methods that sign in here, whether the user has them or not, and those the user has that no longer do.
   * A passkey or the authenticator app that is only a second factor is in `secondFactor`.
   */
  signInMethods: SignInMethodOverview[];
  /** Null when no sign-in method asks for a second factor. */
  secondFactor: {
    /** `required`: a method the user has always asks for one. `enabled`: the user has set one up. `off`: they have none. */
    status: 'required' | 'enabled' | 'off';
    /** The methods whose sign-in asks for a second factor. */
    askedBy: LoginMethodId[];
    /** Those that are on: a passkey, the authenticator app, SMS. */
    factors: SecondFactorOverview[];
    /** The one the user chose to be asked for first; null for the usual order, that of `factors`. */
    preferred: SecondFactor | null;
  } | null;
  /** The authenticator app's recovery codes; null for a user without the app. `codesLeft` is null when it could not be read. */
  recovery: { codesLeft: number | null } | null;
}

/**
 * The signed-in user's sign-in methods: which they have, and removing one. A user adds one with the method's
 * own call: `Madauth.passkey.add()`, `Madauth.password.add()`, `Madauth.emailLink.add()`, the Google or GitHub
 * button with `purpose: 'link'`, or `Madauth.showSetUpAuthenticatorDialog()`. `Madauth.showManageSignInMethodsDialog()` opens
 * all of this in madAuth's dialog.
 */
export interface MethodsApi {
  /**
   * The user's methods, the authenticator app among them (the phone for SMS codes is `Madauth.sms.status()`), and
   * their second factors with the preferred one. Fails with `no_session`.
   */
  list(): Promise<Result<SignInMethods>>;
  /**
   * Every method and second factor the server offers, whether the user has it or not, with the user's own: the
   * rows of madAuth's methods dialog, for an account page of your own. Fails with `no_session`.
   */
  overview(): Promise<Result<SignInMethodsOverview>>;
  /**
   * Removes a password, Google, GitHub, the e-mail link or a passkey (the authenticator app takes a code:
   * `Madauth.authenticator.remove`). Only within two minutes of signing in, else it fails with
   * `reauth_required`. Fails with `only_method` (the user would have no way left to sign in),
   * `required_by_policy` (the last passkey, when a policy requires a second factor), `method_not_found` or
   * `no_session`.
   */
  remove(id: string): Promise<Result>;
}

export function createMethodsApi(core: Core): MethodsApi {
  const call = serverCalls(core);

  const list = async (): Promise<Result<SignInMethods>> => {
    const result = await call<{ methods: SignInMethodInfo[]; secondFactors?: unknown[]; preferredSecondFactor?: unknown }>('/auth/methods', { method: 'GET', session: true });
    if (!result.isSuccess) return result;
    const preferred = result.preferredSecondFactor;
    return ok({
      methods: result.methods,
      secondFactors: (result.secondFactors ?? []).filter(isSecondFactor),
      preferredSecondFactor: isSecondFactor(preferred) ? preferred : null,
    });
  };

  return {
    list,
    async overview() {
      const ready = await core.whenReady();
      if (!ready.isSuccess) return ready;
      const config = core.config();
      const policies = secondFactorPolicies(config);
      const status = <T extends object>(on: unknown, factor: SecondFactor) => (on ? call<T>(`/auth/${factor}/status`, { method: 'GET', session: true }) : undefined);
      const [listed, app, sms] = await Promise.all([
        list(),
        status<{ recoveryCodesLeft: number }>(config?.authenticator, 'authenticator'),
        status<{ phone: string | null }>(config?.sms && (policies.length || config.sso), 'sms'),
      ]);
      if (!listed.isSuccess) return listed;
      // The policies of the user's enterprise connections, which the public settings don't have.
      const asking = [
        ...policies,
        ...listed.methods.flatMap(({ method, signIn, connection }) => (signIn && connection && connection.secondFactor !== 'none' ? [{ method, policy: connection.secondFactor }] : [])),
      ];
      const waysIn = listed.methods.filter((m) => m.signIn);
      const entriesOf = (method: LoginMethodId) =>
        listed.methods.filter((m) => m.method === method).map((m) => ({ ...m, removable: m.removable && !(m.signIn && waysIn.length === 1) }));

      const factors = SECOND_FACTORS.filter((factor) => asking.length && config?.[factor])
        .map((factor): SecondFactorOverview => ({
          factor,
          configured: listed.secondFactors.includes(factor),
          canAdd: factor !== 'passkey' || webauthnSupported(),
          entries: entriesOf(factor),
          ...(factor === 'sms' && sms?.isSuccess && sms.phone ? { phone: sms.phone } : {}),
        }))
        .filter((f) => f.canAdd || f.entries.length);

      const providers = ['google', 'github', ...(config?.providers ?? []).map(({ id }) => id)].filter((id) => core.provider(id)?.renderButton);
      const offered: LoginMethodId[] = [
        ...(config?.password && core.provider('password') ? ['password'] : []),
        ...(config?.emailLink && core.provider('email-link') ? ['email-link'] : []),
        ...(config?.passkey?.signIn && webauthnSupported() ? ['passkey'] : []),
        ...providers,
        ...(config?.authenticator?.signIn ? ['authenticator'] : []),
      ];
      const signInMethods = [...new Set([...offered, ...listed.methods.map((m) => m.method)])]
        .map((method): SignInMethodOverview => {
          const entries = entriesOf(method);
          const name = config?.providers?.find(({ id }) => id === method)?.name ?? entries[0]?.connection?.name;
          return {
            method,
            ...(name ? { name } : {}),
            signIn: entries.length ? entries.some((m) => m.signIn) : true,
            canAdd: offered.includes(method) && (method === 'passkey' || !entries.length),
            entries,
          };
        })
        .filter((row) => row.signIn || !factors.some(({ factor }) => factor === row.method));

      const required = asking.some(({ method, policy }) => policy === 'required' && waysIn.some((m) => m.method === method));
      return ok({
        signInMethods,
        secondFactor: asking.length
          ? {
              status: required ? ('required' as const) : listed.secondFactors.length ? ('enabled' as const) : ('off' as const),
              askedBy: asking.map(({ method }) => method),
              factors,
              preferred: listed.preferredSecondFactor,
            }
          : null,
        recovery: config?.authenticator && entriesOf('authenticator').length ? { codesLeft: app?.isSuccess ? app.recoveryCodesLeft : null } : null,
      });
    },
    async remove(id) {
      const result = await call('/auth/methods/remove', { body: { id }, session: true });
      return result.isSuccess ? ok() : result;
    },
  };
}

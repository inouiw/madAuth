// The keys a server on a key service (aws-kms.ts, vault-transit.ts) has read, kept fresh: read again every five
// minutes, so a rotation reaches every running instance.
import type { JWK } from 'jose';

/** How often madAuth reads its keys again, so a rotation reaches every running instance. */
const REFRESH_MS = 5 * 60 * 1000;

/** How soon after the last read {@link KeptKeys.readSoon} may cause another one. */
const SOON_MS = 10 * 1000;

export interface KeptKeys<S> {
  /** The keys, read again first when it is time; what was read before stays when that fails. */
  current(): Promise<S>;
  /** The key service refused one of the keys: read them again at the next use, not only after five minutes. */
  readSoon(): void;
}

/** Keeps `first` fresh with `load`, which answers why when the keys can't be used. `name` is for the log. */
export function keepKeys<S extends { verificationKeys: JWK[] }>(name: string, first: S, load: () => Promise<S | string>): KeptKeys<S> {
  let state = first;
  let readAt = Date.now();
  let dueAt = readAt + REFRESH_MS;
  let reading: Promise<void> | undefined;
  const keep = (why: string) => console.error(`[madauth] Could not read the ${name} again, so the ones read before stay: ${why}`);
  return {
    async current() {
      if (Date.now() >= dueAt) {
        reading ??= load()
          .then(
            (next) => {
              if (typeof next === 'string') return keep(next);
              // The same list as before keeps its identity: tokens.ts builds its key set once per list.
              const same = JSON.stringify(next.verificationKeys) === JSON.stringify(state.verificationKeys);
              state = same ? { ...next, verificationKeys: state.verificationKeys } : next;
            },
            (e: Error) => keep(e.message),
          )
          .finally(() => {
            readAt = Date.now();
            dueAt = readAt + REFRESH_MS;
            reading = undefined;
          });
        await reading;
      }
      return state;
    },
    readSoon() {
      dueAt = Math.min(dueAt, readAt + SOON_MS);
    },
  };
}

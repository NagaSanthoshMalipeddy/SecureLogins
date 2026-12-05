/**
 * A Map with expiry, standing in for a database or Redis.
 *
 * Everything in this lab lives in memory, so restarting the server logs
 * everyone out and forgets registered users. That keeps the code focused on
 * the login mechanics rather than on persistence.
 */
export class MemoryStore {
  #entries = new Map();

  set(key, value, ttlMs) {
    this.#entries.set(key, { value, expiresAt: ttlMs ? Date.now() + ttlMs : Infinity });
    return value;
  }

  get(key) {
    const entry = this.#entries.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.#entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  /** Get and delete in one step: for one-time values such as authorization codes. */
  take(key) {
    const value = this.get(key);
    this.#entries.delete(key);
    return value;
  }

  delete(key) {
    this.#entries.delete(key);
  }

  /** Live (non-expired) [key, value, expiresAt] triples, for the debug views. */
  entries() {
    const now = Date.now();
    const live = [];
    for (const [key, { value, expiresAt }] of this.#entries) {
      if (now > expiresAt) this.#entries.delete(key);
      else live.push([key, value, expiresAt]);
    }
    return live;
  }
}

/**
 * Remembers an in-flight OAuth/OIDC login between "redirect to provider" and
 * "provider redirects back".
 *
 * The secrets (state, nonce, PKCE verifier) are kept on the server. The browser
 * only gets the `state` value in a short-lived HttpOnly cookie, which binds
 * the login to THIS browser: if an attacker tricks you into opening a callback
 * URL from *their* login, the state won't match your cookie and we reject it.
 *
 * SameSite must be Lax (not Strict) because the callback is a cross-site
 * navigation coming from the provider's domain.
 */
import { MemoryStore } from './memory-store.js';

const TEN_MINUTES = 10 * 60_000;

export function createLoginTransactions(cookieName) {
  const pending = new MemoryStore();
  const cookieOptions = { httpOnly: true, sameSite: 'lax', path: '/', secure: false, maxAge: TEN_MINUTES };

  return {
    begin(res, transaction) {
      pending.set(transaction.state, transaction, TEN_MINUTES);
      res.cookie(cookieName, transaction.state, cookieOptions);
    },

    /** Validate the callback and return the stored transaction, or throw. */
    complete(req, res) {
      const stateFromProvider = req.query.state;
      const stateFromCookie = req.cookies?.[cookieName];
      res.clearCookie(cookieName, cookieOptions);

      if (!stateFromProvider || stateFromProvider !== stateFromCookie) {
        throw new Error('State mismatch: this callback does not belong to a login started in this browser');
      }
      const transaction = pending.take(stateFromProvider);
      if (!transaction) throw new Error('Login transaction expired or already used. Please try again.');
      return transaction;
    },
  };
}

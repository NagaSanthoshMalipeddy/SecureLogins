/**
 * Server-side sessions, written by hand so you can see every moving part.
 * (In real projects you'd use express-session, but it does the same thing.)
 *
 * The idea:
 *   1. After a successful login the server creates a record:
 *        sessions["k3Jx...random..."] = { user, createdAt, ... }
 *   2. It sends ONLY the random ID to the browser in a cookie:
 *        Set-Cookie: lab_sid=k3Jx...; HttpOnly; SameSite=Lax; Path=/
 *   3. The browser automatically attaches that cookie to every later request.
 *   4. The server looks the ID up to find out who is calling.
 *
 * The cookie is just a pointer; all the real data stays on the server. That is
 * why logout is easy and instant: delete the record and the pointer is dead.
 *
 * Cookie flags that matter:
 *   HttpOnly   JavaScript cannot read the cookie, so an XSS bug cannot steal it.
 *   SameSite   Lax: the cookie is not sent on cross-site POSTs, which blocks most
 *              CSRF attacks. Strict is even tighter.
 *   Secure     Only send over HTTPS. Must be on in production; it is off here
 *              only because the lab runs on plain http://localhost.
 */
import { randomToken } from './crypto-utils.js';

const MINUTE = 60_000;

export function createSessionStore({
  cookieName,
  idleTimeoutMs = 30 * MINUTE, // log out after 30 minutes without activity
  absoluteTimeoutMs = 8 * 60 * MINUTE, // ...and after 8 hours no matter what
}) {
  const sessions = new Map();

  const cookieOptions = { httpOnly: true, sameSite: 'lax', path: '/', secure: false };

  function isExpired(session, now = Date.now()) {
    return now - session.lastSeenAt > idleTimeoutMs || now - session.createdAt > absoluteTimeoutMs;
  }

  /** Middleware: sets req.session to the caller's session, or null. */
  function middleware(req, res, next) {
    req.session = null;
    const sessionId = req.cookies?.[cookieName];
    const session = sessionId && sessions.get(sessionId);

    if (session && !isExpired(session)) {
      session.lastSeenAt = Date.now(); // "sliding" idle timeout
      req.session = session;
    } else if (session) {
      sessions.delete(sessionId);
    }
    next();
  }

  /**
   * Create a brand-new session after login.
   *
   * We ALWAYS generate a new ID here, even if the browser already had one.
   * Re-using a pre-login ID enables "session fixation": an attacker plants a
   * known session ID in the victim's browser, waits for them to log in, then
   * uses the same ID.
   */
  function start(req, res, data) {
    if (req.session) sessions.delete(req.session.id);

    const now = Date.now();
    const session = { id: randomToken(), createdAt: now, lastSeenAt: now, ...data };
    sessions.set(session.id, session);
    res.cookie(cookieName, session.id, cookieOptions);
    req.session = session;
    return session;
  }

  function end(req, res) {
    if (req.session) sessions.delete(req.session.id);
    res.clearCookie(cookieName, cookieOptions);
    req.session = null;
  }

  /** Middleware for JSON APIs that need a logged-in user. */
  function requireSession(req, res, next) {
    if (!req.session?.user) {
      return res.status(401).json({ error: 'not_logged_in', message: 'No valid session cookie' });
    }
    next();
  }

  /** Snapshot of all sessions for the "look inside the server" debug views. */
  function list() {
    return [...sessions.values()]
      .filter((s) => !isExpired(s))
      .map((s) => ({
        id: `${s.id.slice(0, 6)}…`, // never expose full session IDs
        user: s.user?.username ?? s.user?.displayName ?? null,
        method: s.method,
        createdAt: new Date(s.createdAt).toISOString(),
        idleExpiresAt: new Date(s.lastSeenAt + idleTimeoutMs).toISOString(),
      }));
  }

  return { cookieName, middleware, start, end, requireSession, list };
}

/**
 * 2. SESSION-BASED AUTHENTICATION (stateful)
 *
 *   login   ->  server stores { user } under a random ID, sends the ID as an
 *               HttpOnly cookie
 *   later   ->  browser sends the cookie automatically; server looks it up
 *   logout  ->  server deletes the record; the cookie is now worthless
 *
 * Pros: instant logout/revocation, nothing sensitive in the browser, simple.
 * Cons: the server must store sessions (shared store like Redis if you run
 *       several servers); cookies are tied to one site.
 *
 *   POST /api/session/login
 *   GET  /api/session/me
 *   GET  /api/session/whoami  like /me, but 200 + null when logged out
 *   POST /api/session/logout
 *   GET  /api/session/store   peek at the server-side session table
 */
import { Router } from 'express';
import { authenticateWithPassword, toPublicUser } from '../users.js';
import { labSessions } from '../sessions.js';

export const sessionRouter = Router();

sessionRouter.post('/login', async (req, res) => {
  const { username, password } = req.body ?? {};
  const user = await authenticateWithPassword(username, password);

  labSessions.start(req, res, { user: toPublicUser(user), method: 'password' });
  res.json({
    user: toPublicUser(user),
    message: `Logged in. The server created a session and sent its ID in the "${labSessions.cookieName}" cookie.`,
  });
});

/** "Who am I?": used by every page's header to show the current login. */
sessionRouter.get('/me', labSessions.requireSession, (req, res) => {
  const { user, method, createdAt } = req.session;
  res.json({ user, method, createdAt: new Date(createdAt).toISOString() });
});

/** Same question, but answers 200 with user=null instead of 401 (keeps the console quiet). */
sessionRouter.get('/whoami', (req, res) => {
  res.json({ user: req.session?.user ?? null, method: req.session?.method ?? null });
});

sessionRouter.post('/logout', (req, res) => {
  labSessions.end(req, res);
  res.json({ loggedOut: true, message: 'Session deleted on the server and cookie cleared.' });
});

sessionRouter.get('/store', (req, res) => {
  res.json(labSessions.list());
});

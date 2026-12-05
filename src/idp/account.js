/**
 * MockID account dashboard and logout.
 *
 *   GET  /         see your SSO session and which apps used it
 *   POST /logout   sign out from the dashboard
 *   GET  /logout   OIDC "end_session_endpoint": apps redirect here to log the
 *                  user out of MockID too ("RP-initiated logout")
 */
import { Router } from 'express';
import { decodeJwt } from '../shared/jwt.js';
import { findClient } from './clients.js';
import { findUserById } from './users.js';
import { ssoSessions, consents } from './store.js';
import { accountPage, loginPage, signedOutPage } from './views.js';

export const accountRouter = Router();

accountRouter.get('/', (req, res) => {
  const session = req.session;
  if (!session) return res.send(loginPage({}));

  const grantedConsents = [...consents.entries()]
    .filter(([key]) => key.startsWith(`${session.userId}|`))
    .map(([key, scopes]) => ({ client: findClient(key.split('|')[1])?.name, scopes: [...scopes] }));

  res.send(accountPage({ user: findUserById(session.userId), session, appNames: session.appNames, grantedConsents }));
});

accountRouter.post('/logout', (req, res) => {
  ssoSessions.end(req, res);
  res.send(signedOutPage());
});

accountRouter.get('/logout', (req, res) => {
  ssoSessions.end(req, res);

  // Only redirect to a post-logout URI that the client registered, otherwise
  // this endpoint would be an open redirect. We identify the client from
  // client_id or from the id_token_hint (decoding is enough: we only use it to
  // pick an allow-list, never to trust any claim).
  const redirectUri = req.query.post_logout_redirect_uri;
  let clientId = req.query.client_id;
  if (!clientId && typeof req.query.id_token_hint === 'string') {
    try {
      clientId = decodeJwt(req.query.id_token_hint).payload.aud;
    } catch {
      /* ignore a malformed hint */
    }
  }
  const client = findClient(clientId);
  if (client && client.postLogoutRedirectUris.includes(redirectUri)) return res.redirect(redirectUri);
  res.send(signedOutPage());
});

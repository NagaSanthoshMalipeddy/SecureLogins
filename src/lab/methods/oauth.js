/**
 * 5. OAUTH 2.0: delegated AUTHORIZATION (not login!)
 *
 * Scenario: you are already logged in to Login Lab. You want Login Lab to show
 * your photos stored at MockID. You must NOT give Login Lab your MockID
 * password. Instead:
 *
 *   1. Login Lab redirects you to MockID /authorize?scope=photos.read
 *   2. You log in AT MOCKID and approve "View your photos"
 *   3. MockID redirects back with a one-time code
 *   4. Login Lab's server exchanges code + client_secret for an access token
 *   5. Login Lab calls MockID's photo API with that token
 *
 * Login Lab never learns your MockID password, gets only the permission you
 * approved, and you can revoke it. Notice: no ID token, no `openid` scope.
 * Plain OAuth tells the app what it may ACCESS, not WHO you are. Using OAuth
 * alone for login is a classic mistake; that's what OIDC (method 6) adds.
 *
 * This is the classic "confidential client" flow with a client_secret. Modern
 * guidance (OAuth 2.1 / RFC 9700) says to add PKCE here too; methods 6 and 7
 * show PKCE.
 *
 *   GET  /oauth/start            begin
 *   GET  /oauth/callback         MockID redirects here
 *   GET  /api/oauth/status       is MockID connected?
 *   GET  /api/oauth/photos       call the protected API with the token
 *   POST /api/oauth/disconnect   forget the token
 */
import { Router } from 'express';
import { LAB, IDP, CLIENTS } from '../../config.js';
import { OidcClient } from '../../shared/oidc-client.js';
import { createLoginTransactions } from '../../shared/login-transactions.js';
import { labSessions } from '../sessions.js';

const mockId = new OidcClient({
  issuer: IDP.issuer,
  clientId: CLIENTS.lab.clientId,
  clientSecret: CLIENTS.lab.clientSecret,
  redirectUri: `${LAB.origin}/oauth/callback`,
});
const transactions = createLoginTransactions('lab_oauth_tx');
const backToPage = (res, params) => res.redirect(`/oauth.html?${new URLSearchParams(params)}`);

export const oauthRouter = Router();

oauthRouter.get('/oauth/start', async (req, res) => {
  if (!req.session?.user) return backToPage(res, { error: 'Log in to Login Lab first (OAuth is not a login method).' });

  const { url, transaction } = await mockId.createAuthorizationRequest({ scope: 'photos.read', usePkce: false });
  // Bind the flow to the current Login Lab session too.
  transactions.begin(res, { ...transaction, sessionId: req.session.id });
  res.redirect(url);
});

oauthRouter.get('/oauth/callback', async (req, res) => {
  let transaction;
  try {
    transaction = transactions.complete(req, res);
  } catch (err) {
    return backToPage(res, { error: err.message });
  }
  if (req.query.error) return backToPage(res, { error: `${req.query.error}: ${req.query.error_description ?? ''}` });
  if (req.session?.id !== transaction.sessionId) return backToPage(res, { error: 'Your Login Lab session changed during the flow.' });

  try {
    const tokens = await mockId.exchangeCode({ code: String(req.query.code) });
    // The access token stays on OUR server, inside the session. The browser
    // never sees it.
    req.session.photosGrant = {
      accessToken: tokens.access_token,
      scope: tokens.scope,
      expiresAt: Date.now() + tokens.expires_in * 1000,
      receivedIdToken: Boolean(tokens.id_token),
    };
    backToPage(res, { connected: '1' });
  } catch (err) {
    backToPage(res, { error: err.message });
  }
});

oauthRouter.get('/api/oauth/status', labSessions.requireSession, (req, res) => {
  const grant = req.session.photosGrant;
  if (!grant) return res.json({ connected: false });
  res.json({
    connected: true,
    scope: grant.scope,
    expiresAt: new Date(grant.expiresAt).toISOString(),
    accessTokenPreview: `${grant.accessToken.slice(0, 8)}… (kept on the server)`,
    receivedIdToken: grant.receivedIdToken,
  });
});

oauthRouter.get('/api/oauth/photos', labSessions.requireSession, async (req, res) => {
  const grant = req.session.photosGrant;
  if (!grant) return res.status(400).json({ error: 'not_connected', message: 'Connect MockID first' });

  try {
    const result = await mockId.callApi(`${IDP.issuer}/api/photos`, grant.accessToken);
    res.json({ calledApi: `GET ${IDP.issuer}/api/photos`, withHeader: 'Authorization: Bearer <access token>', result });
  } catch (err) {
    if (err.error === 'invalid_token') delete req.session.photosGrant;
    res.status(502).json({ error: err.error, message: err.message });
  }
});

oauthRouter.post('/api/oauth/disconnect', labSessions.requireSession, (req, res) => {
  delete req.session.photosGrant;
  res.json({ disconnected: true });
});

/**
 * 6. OPENID CONNECT (OIDC): "Sign in with MockID"
 *
 * OIDC = OAuth 2.0 + an identity layer. Ask for the `openid` scope and the
 * token response also contains an ID TOKEN: a JWT signed by the provider that
 * says who logged in. Combined with PKCE (method 7) this is the
 * "Authorization Code + PKCE" flow that modern apps should use.
 *
 *   1. /oidc/start     redirect to MockID with scope=openid profile email,
 *                      plus state, nonce and a PKCE code_challenge
 *   2. user logs in at MockID (or is already logged in: SSO, method 8)
 *   3. /oidc/callback  check state, exchange code + client_secret + code_verifier,
 *                      VERIFY the ID token, create a normal Login Lab session
 *
 * After step 3 the app is back to plain session-based auth (method 2). The
 * IdP is only involved at login time.
 *
 *   GET /oidc/start?prompt=login&returnTo=sso
 *   GET /oidc/callback
 *   GET /api/oidc/me
 *   GET /oidc/logout?returnTo=sso   log out here AND at MockID
 */
import { Router } from 'express';
import { LAB, IDP, CLIENTS } from '../../config.js';
import { OidcClient } from '../../shared/oidc-client.js';
import { createLoginTransactions } from '../../shared/login-transactions.js';
import { decodeJwt } from '../../shared/jwt.js';
import { labSessions } from '../sessions.js';

const mockId = new OidcClient({
  issuer: IDP.issuer,
  clientId: CLIENTS.lab.clientId,
  clientSecret: CLIENTS.lab.clientSecret,
  redirectUri: `${LAB.origin}/oidc/callback`,
});
const transactions = createLoginTransactions('lab_oidc_tx');

// Only these pages may be returned to (avoids an open redirect).
const RETURN_PAGES = { oidc: '/oidc.html', sso: '/sso.html' };
const returnPage = (key) => RETURN_PAGES[key] ?? RETURN_PAGES.oidc;

export const oidcRouter = Router();

oidcRouter.get('/oidc/start', async (req, res) => {
  const prompt = req.query.prompt === 'login' ? 'login' : undefined;
  const { url, transaction } = await mockId.createAuthorizationRequest({
    scope: 'openid profile email',
    usePkce: true,
    useNonce: true,
    prompt,
  });
  transactions.begin(res, { ...transaction, returnTo: returnPage(req.query.returnTo) });
  res.redirect(url);
});

oidcRouter.get('/oidc/callback', async (req, res) => {
  let transaction;
  try {
    transaction = transactions.complete(req, res);
  } catch (err) {
    return res.redirect(`${RETURN_PAGES.oidc}?${new URLSearchParams({ error: err.message })}`);
  }
  const fail = (message) => res.redirect(`${transaction.returnTo}?${new URLSearchParams({ error: message })}`);
  if (req.query.error) return fail(`${req.query.error}: ${req.query.error_description ?? ''}`);

  try {
    const tokens = await mockId.exchangeCode({ code: String(req.query.code), codeVerifier: transaction.codeVerifier });
    const claims = await mockId.verifyIdToken(tokens.id_token, { nonce: transaction.nonce });
    const userinfo = await mockId.fetchUserInfo(tokens.access_token);

    // Identify the user by issuer + sub (never by email: emails can change or
    // be re-assigned). Then start a regular Login Lab session.
    labSessions.start(req, res, {
      method: 'oidc',
      user: {
        id: `${IDP.issuer}|${claims.sub}`,
        username: claims.preferred_username,
        displayName: claims.name,
        email: claims.email,
        source: 'MockID',
      },
      oidc: { idToken: tokens.id_token, claims, userinfo, scope: tokens.scope },
    });
    res.redirect(transaction.returnTo);
  } catch (err) {
    fail(err.message);
  }
});

oidcRouter.get('/api/oidc/me', labSessions.requireSession, (req, res) => {
  const { oidc, user } = req.session;
  if (!oidc) return res.status(404).json({ error: 'not_oidc_session', message: 'You are logged in, but not via OIDC' });

  res.json({
    user,
    idToken: oidc.idToken,
    idTokenDecoded: decodeJwt(oidc.idToken),
    checksPerformed: [
      'signature verified with MockID public key (JWKS, matched by kid)',
      `iss === "${IDP.issuer}"`,
      `aud === "${CLIENTS.lab.clientId}"`,
      'exp is in the future',
      'nonce matches the one stored when the login started',
    ],
    userinfo: oidc.userinfo,
    grantedScope: oidc.scope,
  });
});

oidcRouter.get('/oidc/logout', async (req, res) => {
  const idToken = req.session?.oidc?.idToken;
  labSessions.end(req, res);
  const logoutUrl = await mockId.buildLogoutUrl({
    idTokenHint: idToken,
    postLogoutRedirectUri: `${LAB.origin}${returnPage(req.query.returnTo)}`,
  });
  res.redirect(logoutUrl);
});

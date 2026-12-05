/**
 * The FRONT CHANNEL of OAuth 2.0 / OIDC: everything that happens in the
 * user's browser at the identity provider.
 *
 *   GET  /authorize   an app sends the user here to ask for access
 *   POST /login       the user proves who they are (to MockID, not to the app)
 *   POST /consent     the user approves (or denies) the requested scopes
 *
 * The end result is a redirect back to the app carrying a short-lived,
 * one-time authorization CODE. Not a token: tokens never travel through the
 * browser's address bar in the Authorization Code flow.
 */
import { Router } from 'express';
import { randomToken } from '../shared/crypto-utils.js';
import { findClient } from './clients.js';
import { authenticate } from './users.js';
import { ssoSessions, pendingRequests, authorizationCodes, consents } from './store.js';
import { loginPage, consentPage, errorPage } from './views.js';

const TEN_MINUTES = 10 * 60_000;
const CODE_LIFETIME_MS = 60_000;

const asString = (value) => (typeof value === 'string' ? value : undefined);
const nowInSeconds = () => Math.floor(Date.now() / 1000);

export const authorizeRouter = Router();

// ---------------------------------------------------------------------------
// GET /authorize
// ---------------------------------------------------------------------------
authorizeRouter.get('/authorize', (req, res) => {
  const result = validateAuthorizationRequest(req.query);

  // client_id or redirect_uri are bad: we can't trust where to send the user,
  // so show an error page instead of redirecting (prevents "open redirects").
  if (result.fatal) return res.status(400).send(errorPage(result.fatal));

  // Any other problem is reported back to the (now verified) redirect_uri.
  if (result.error) return redirectToClient(res, result.redirectUri, { ...result.error, state: result.state });

  const requestId = randomToken(16);
  pendingRequests.set(requestId, result.request, TEN_MINUTES);
  continueAuthorization(req, res, requestId);
});

function validateAuthorizationRequest(query) {
  const clientId = asString(query.client_id);
  const redirectUri = asString(query.redirect_uri);
  const state = asString(query.state);

  const client = findClient(clientId);
  if (!client) return { fatal: `Unknown client_id "${clientId ?? ''}"` };
  if (!client.redirectUris.includes(redirectUri)) {
    return { fatal: `redirect_uri "${redirectUri ?? ''}" is not registered for ${client.name}` };
  }

  const fail = (error, description) => ({ redirectUri, state, error: { error, error_description: description } });

  if (query.response_type !== 'code') {
    return fail('unsupported_response_type', 'Only response_type=code (Authorization Code flow) is supported');
  }

  const scopes = (asString(query.scope) ?? '').split(' ').filter(Boolean);
  const unknownScopes = scopes.filter((s) => !client.allowedScopes.includes(s));
  if (scopes.length === 0 || unknownScopes.length > 0) {
    return fail('invalid_scope', `Scope not allowed: ${unknownScopes.join(' ') || '(empty)'}`);
  }

  const codeChallenge = asString(query.code_challenge);
  if (codeChallenge && query.code_challenge_method !== 'S256') {
    return fail('invalid_request', 'Only code_challenge_method=S256 is supported');
  }
  if (!codeChallenge && client.type === 'public') {
    return fail('invalid_request', 'Public clients must use PKCE (code_challenge is required)');
  }

  const prompt = asString(query.prompt);
  return {
    request: { clientId, redirectUri, scopes, state, nonce: asString(query.nonce), codeChallenge, prompt },
  };
}

// ---------------------------------------------------------------------------
// The decision engine: login? consent? or straight back with a code?
// ---------------------------------------------------------------------------
function continueAuthorization(req, res, requestId, { justLoggedIn = false } = {}) {
  const request = pendingRequests.get(requestId);
  if (!request) return res.status(400).send(errorPage('This sign-in request expired. Go back to the app and try again.'));
  const client = findClient(request.clientId);
  const session = req.session;

  // 1) Does the user need to log in?
  //    No MockID session, or the app explicitly asked for a fresh login.
  //    If a session exists and the app did not ask for prompt=login,
  //    we skip straight ahead: THIS is single sign-on.
  const mustLogIn = !session || (request.prompt === 'login' && !justLoggedIn);
  if (mustLogIn) {
    if (request.prompt === 'none') return finishWithError(res, requestId, request, 'login_required');
    return res.send(loginPage({ client, requestId }));
  }

  // 2) Does the user need to approve scopes they haven't approved before?
  const missing = scopesNeedingConsent(client, session.userId, request.scopes);
  if (missing.length > 0 || request.prompt === 'consent') {
    if (request.prompt === 'none') return finishWithError(res, requestId, request, 'consent_required');
    return res.send(consentPage({ client, user: session.user, scopes: request.scopes, requestId }));
  }

  // 3) All good: issue the authorization code.
  issueCode(req, res, requestId, request);
}

function scopesNeedingConsent(client, userId, scopes) {
  const granted = consents.get(`${userId}|${client.clientId}`) ?? new Set();
  return scopes.filter((s) => !client.preApprovedScopes.includes(s) && !granted.has(s));
}

function issueCode(req, res, requestId, request) {
  pendingRequests.delete(requestId);
  const session = req.session;
  const code = randomToken();

  // Everything the token endpoint needs to check later is bound to the code.
  authorizationCodes.set(
    code,
    {
      clientId: request.clientId,
      redirectUri: request.redirectUri,
      scopes: request.scopes,
      nonce: request.nonce,
      codeChallenge: request.codeChallenge,
      userId: session.userId,
      authTime: session.authTime,
    },
    CODE_LIFETIME_MS
  );

  const appName = findClient(request.clientId).name;
  if (!session.appNames.includes(appName)) session.appNames.push(appName);

  redirectToClient(res, request.redirectUri, { code, state: request.state });
}

function finishWithError(res, requestId, request, error, description) {
  pendingRequests.delete(requestId);
  redirectToClient(res, request.redirectUri, { error, error_description: description, state: request.state });
}

function redirectToClient(res, redirectUri, params) {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, value);
  }
  res.redirect(url.href);
}

// ---------------------------------------------------------------------------
// POST /login: the user authenticates to MockID with username + password
// ---------------------------------------------------------------------------
authorizeRouter.post('/login', async (req, res) => {
  const { requestId = '', username = '', password = '' } = req.body ?? {};
  const pending = requestId ? pendingRequests.get(requestId) : undefined;
  if (requestId && !pending) {
    return res.status(400).send(errorPage('This sign-in request expired. Go back to the app and try again.'));
  }
  const client = pending && findClient(pending.clientId);

  const user = await authenticate(username, password);
  if (!user) {
    return res.status(401).send(loginPage({ client, requestId, username, error: 'Invalid username or password' }));
  }

  // Create the SSO session (MockID's own cookie).
  ssoSessions.start(req, res, {
    userId: user.id,
    user: { id: user.id, username: user.username, name: user.name },
    method: 'password',
    authTime: nowInSeconds(),
    appNames: [],
  });

  if (!pending) return res.redirect('/');
  continueAuthorization(req, res, requestId, { justLoggedIn: true });
});

// ---------------------------------------------------------------------------
// POST /consent: the user approves or denies
// ---------------------------------------------------------------------------
authorizeRouter.post('/consent', (req, res) => {
  const { requestId = '', decision } = req.body ?? {};
  const request = pendingRequests.get(requestId);
  if (!request) return res.status(400).send(errorPage('This sign-in request expired. Go back to the app and try again.'));
  if (!req.session) return continueAuthorization(req, res, requestId);

  if (decision !== 'approve') {
    return finishWithError(res, requestId, request, 'access_denied', 'The user denied the request');
  }

  const key = `${req.session.userId}|${request.clientId}`;
  const granted = consents.get(key) ?? new Set();
  request.scopes.forEach((s) => granted.add(s));
  consents.set(key, granted);

  issueCode(req, res, requestId, request);
});

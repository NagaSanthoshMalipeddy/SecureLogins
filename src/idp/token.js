/**
 * The BACK CHANNEL: POST /token
 *
 * The app trades the one-time authorization code for tokens. For a server-side
 * app this is a direct server-to-server call. For a browser app (public
 * client) it's a fetch() from JavaScript, protected by PKCE instead of a secret.
 *
 * Checks, in order:
 *   1. Who is the client? (client_secret for confidential clients)
 *   2. Is the code real, unused, unexpired, and issued to THIS client?
 *   3. Is redirect_uri identical to the one used in /authorize?
 *   4. PKCE: does SHA256(code_verifier) equal the code_challenge from /authorize?
 *
 * Then it returns:
 *   access_token  lets the app call APIs (here: /userinfo, /api/photos)
 *   id_token      OIDC only: a signed JWT saying who the user is
 */
import { Router } from 'express';
import { IDP } from '../config.js';
import { randomToken, sha256, createCodeChallenge, safeEqual } from '../shared/crypto-utils.js';
import { signJwt } from '../shared/jwt.js';
import { findClient, verifyClientSecret } from './clients.js';
import { findUserById } from './users.js';
import { signingKey } from './keys.js';
import { authorizationCodes, accessTokens } from './store.js';
import { allowLabOrigin } from './cors.js';

const ACCESS_TOKEN_LIFETIME_S = 10 * 60;
const ID_TOKEN_LIFETIME_S = 5 * 60;

export const tokenRouter = Router();

tokenRouter.options('/token', allowLabOrigin);

tokenRouter.post('/token', allowLabOrigin, (req, res) => {
  // Tokens must never be cached by browsers or proxies.
  res.set('Cache-Control', 'no-store');
  const body = req.body ?? {};
  const oauthError = (status, error, description) => res.status(status).json({ error, error_description: description });

  // 1. Client authentication
  const { clientId, clientSecret } = readClientCredentials(req);
  const client = findClient(clientId);
  if (!client) return oauthError(401, 'invalid_client', 'Unknown client');
  if (client.type === 'confidential' && !verifyClientSecret(client, clientSecret)) {
    return oauthError(401, 'invalid_client', 'Client authentication failed');
  }

  if (body.grant_type !== 'authorization_code') {
    return oauthError(400, 'unsupported_grant_type', 'Only authorization_code is supported');
  }

  // 2. The code. take() deletes it immediately: a code can be used ONCE, even
  //    if this attempt fails. (A stricter server would also revoke tokens
  //    already issued for a code that is presented twice.)
  const grant = authorizationCodes.take(String(body.code ?? ''));
  if (!grant) return oauthError(400, 'invalid_grant', 'Code is invalid, expired, or already used');
  if (grant.clientId !== client.clientId) return oauthError(400, 'invalid_grant', 'Code was issued to another client');

  // 3. redirect_uri must match exactly
  if (grant.redirectUri !== body.redirect_uri) return oauthError(400, 'invalid_grant', 'redirect_uri mismatch');

  // 4. PKCE
  if (grant.codeChallenge) {
    const verifier = String(body.code_verifier ?? '');
    if (!verifier) return oauthError(400, 'invalid_grant', 'code_verifier is required (PKCE)');
    if (!safeEqual(createCodeChallenge(verifier), grant.codeChallenge)) {
      return oauthError(400, 'invalid_grant', 'PKCE verification failed: code_verifier does not match code_challenge');
    }
  } else if (body.code_verifier) {
    return oauthError(400, 'invalid_grant', 'code_verifier sent but no code_challenge was used');
  }

  // Issue tokens
  const user = findUserById(grant.userId);
  const accessToken = randomToken();
  accessTokens.set(
    sha256(accessToken),
    { userId: user.id, clientId: client.clientId, scopes: grant.scopes },
    ACCESS_TOKEN_LIFETIME_S * 1000
  );

  const response = {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_LIFETIME_S,
    scope: grant.scopes.join(' '),
  };

  if (grant.scopes.includes('openid')) {
    response.id_token = createIdToken({ user, client, grant });
  }

  res.json(response);
});

/** Client credentials come either as HTTP Basic auth or in the form body. */
function readClientCredentials(req) {
  const header = req.get('authorization') ?? '';
  if (header.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    return {
      clientId: decodeURIComponent(decoded.slice(0, separator)),
      clientSecret: decodeURIComponent(decoded.slice(separator + 1)),
    };
  }
  return { clientId: req.body?.client_id, clientSecret: req.body?.client_secret };
}

/**
 * The ID token: a JWT signed with MockID's private key (RS256).
 *   iss        who issued it (MockID)
 *   sub        stable, unique user id at MockID: use THIS to identify users
 *   aud        which app it is for (the client_id)
 *   exp / iat  validity window
 *   auth_time  when the user actually typed their password
 *   nonce      echo of the app's nonce (replay protection)
 */
function createIdToken({ user, client, grant }) {
  const claims = {
    iss: IDP.issuer,
    sub: user.id,
    aud: client.clientId,
    auth_time: grant.authTime,
    ...(grant.nonce && { nonce: grant.nonce }),
    ...(grant.scopes.includes('profile') && { name: user.name, preferred_username: user.username }),
    ...(grant.scopes.includes('email') && { email: user.email, email_verified: true }),
  };
  return signJwt(claims, {
    alg: 'RS256',
    key: signingKey.privateKey,
    kid: signingKey.kid,
    expiresInSeconds: ID_TOKEN_LIFETIME_S,
  });
}

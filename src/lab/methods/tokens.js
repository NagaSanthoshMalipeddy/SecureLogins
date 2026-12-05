/**
 * 4. ACCESS TOKEN + REFRESH TOKEN
 *
 * Fixes the "can't revoke a JWT" problem by splitting into two tokens:
 *
 *   access token   short-lived JWT (30 s here, typically 5-15 min). Sent on
 *                  every API call. Stateless and fast. If stolen, it's only
 *                  useful briefly.
 *   refresh token  long-lived random string, stored (hashed) on the server.
 *                  Used ONLY to get new access tokens at /refresh. Because it
 *                  is checked against the database, it can be revoked.
 *
 * Here the refresh token lives in an HttpOnly cookie scoped to /api/tokens,
 * so page JavaScript can never read it, and it's not sent to other endpoints.
 *
 * Refresh token ROTATION + REUSE DETECTION:
 *   Every /refresh call returns a NEW refresh token and marks the old one used.
 *   If a used token is ever presented again, someone has a stolen copy. We
 *   can't tell who's legit, so we revoke the whole "family" (all tokens that
 *   descended from the same login) and force a fresh login.
 *
 *   POST /api/tokens/login
 *   POST /api/tokens/refresh
 *   GET  /api/tokens/me
 *   POST /api/tokens/logout
 *   GET  /api/tokens/store    peek at the refresh-token table
 */
import { Router } from 'express';
import { randomToken, sha256 } from '../../shared/crypto-utils.js';
import { authenticateWithPassword, findUserById, toPublicUser } from '../users.js';
import { issueLabJwt, requireBearerJwt } from '../lab-jwt.js';

const TOKEN_USE = 'access';
const ACCESS_TOKEN_LIFETIME_S = 30;
const REFRESH_TOKEN_LIFETIME_MS = 24 * 60 * 60_000;
const REFRESH_COOKIE = 'lab_rt';
const refreshCookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  secure: false, // true in production (HTTPS)
  path: '/api/tokens', // only sent to these endpoints
  maxAge: REFRESH_TOKEN_LIFETIME_MS,
};

/** sha256(refreshToken) -> { userId, familyId, createdAt, expiresAt, usedAt } */
const refreshTokens = new Map();

export const tokensRouter = Router();

function issueTokenPair(res, user, familyId = randomToken(8)) {
  const accessToken = issueLabJwt(user, { expiresInSeconds: ACCESS_TOKEN_LIFETIME_S, tokenUse: TOKEN_USE });

  const refreshToken = randomToken();
  const now = Date.now();
  // Store only a hash: a leaked database must not contain usable tokens.
  refreshTokens.set(sha256(refreshToken), {
    userId: user.id,
    familyId,
    createdAt: now,
    expiresAt: now + REFRESH_TOKEN_LIFETIME_MS,
    usedAt: null,
  });
  res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions);

  return { access_token: accessToken, token_type: 'Bearer', expires_in: ACCESS_TOKEN_LIFETIME_S };
}

function revokeFamily(familyId) {
  for (const [hash, record] of refreshTokens) {
    if (record.familyId === familyId) refreshTokens.delete(hash);
  }
}

function rejectRefresh(res, status, error, message) {
  res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
  res.status(status).json({ error, message });
}

tokensRouter.post('/login', async (req, res) => {
  const { username, password } = req.body ?? {};
  const user = await authenticateWithPassword(username, password);
  res.json({ ...issueTokenPair(res, user), user: toPublicUser(user) });
});

tokensRouter.post('/refresh', (req, res) => {
  const presented = req.cookies[REFRESH_COOKIE];
  if (!presented) return rejectRefresh(res, 401, 'no_refresh_token', 'No refresh token cookie. Please log in.');

  const record = refreshTokens.get(sha256(presented));
  if (!record) return rejectRefresh(res, 401, 'invalid_refresh_token', 'Unknown or revoked refresh token. Please log in.');

  if (record.usedAt) {
    revokeFamily(record.familyId);
    return rejectRefresh(
      res,
      401,
      'refresh_token_reused',
      'This refresh token was already used. That suggests it was stolen, so every token from this login was revoked.'
    );
  }
  if (Date.now() > record.expiresAt) {
    refreshTokens.delete(sha256(presented));
    return rejectRefresh(res, 401, 'refresh_token_expired', 'Refresh token expired. Please log in.');
  }

  // Rotate: mark the old one used and hand out a brand-new pair.
  record.usedAt = Date.now();
  const user = findUserById(record.userId);
  res.json(issueTokenPair(res, user, record.familyId));
});

tokensRouter.get('/me', requireBearerJwt(TOKEN_USE), (req, res) => {
  const secondsLeft = req.claims.exp - Math.floor(Date.now() / 1000);
  res.json({ claims: req.claims, message: `Access token accepted (expires in ${secondsLeft}s).` });
});

tokensRouter.post('/logout', (req, res) => {
  const presented = req.cookies[REFRESH_COOKIE];
  const record = presented && refreshTokens.get(sha256(presented));
  if (record) revokeFamily(record.familyId);
  res.clearCookie(REFRESH_COOKIE, refreshCookieOptions);
  res.json({
    loggedOut: true,
    message: 'Refresh token revoked on the server. The current access token still works until it expires (max 30s).',
  });
});

tokensRouter.get('/store', (req, res) => {
  res.json(
    [...refreshTokens.entries()].map(([hash, r]) => ({
      storedHash: `${hash.slice(0, 10)}…`,
      user: findUserById(r.userId)?.username,
      family: r.familyId,
      status: r.usedAt ? 'used (rotated)' : 'active',
      expiresAt: new Date(r.expiresAt).toISOString(),
    }))
  );
});

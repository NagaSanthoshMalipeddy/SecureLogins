/**
 * 3. JWT AUTHENTICATION (stateless)
 *
 *   login   ->  server signs a JWT { sub, name, exp } and returns it in JSON
 *   later   ->  client sends  Authorization: Bearer <jwt>
 *               server checks the signature + expiry. No lookup needed.
 *   logout  ->  client throws the token away... but a copy stays valid until
 *               it expires. That is the big trade-off of stateless tokens.
 *
 * Pros: no server-side storage, works across services and domains, easy for
 *       mobile apps and APIs.
 * Cons: hard to revoke early, payload is readable by anyone, storing it in
 *       the browser exposes it to XSS.
 *
 *   POST /api/jwt/login
 *   GET  /api/jwt/me       protected by requireBearerJwt
 *   POST /api/jwt/verify   check any token (try tampering with one!)
 */
import { Router } from 'express';
import { decodeJwt } from '../../shared/jwt.js';
import { authenticateWithPassword, toPublicUser } from '../users.js';
import { issueLabJwt, verifyLabJwt, requireBearerJwt } from '../lab-jwt.js';

const TOKEN_USE = 'jwt-demo';
const LIFETIME_SECONDS = 15 * 60;

export const jwtRouter = Router();

jwtRouter.post('/login', async (req, res) => {
  const { username, password } = req.body ?? {};
  const user = await authenticateWithPassword(username, password);

  const token = issueLabJwt(user, { expiresInSeconds: LIFETIME_SECONDS, tokenUse: TOKEN_USE });
  res.json({ token, decoded: decodeJwt(token), user: toPublicUser(user) });
});

jwtRouter.get('/me', requireBearerJwt(TOKEN_USE), (req, res) => {
  res.json({
    claims: req.claims,
    message: 'Authenticated purely by verifying the signature. The server did not look anything up.',
  });
});

jwtRouter.post('/verify', async (req, res) => {
  try {
    const claims = await verifyLabJwt(String(req.body?.token ?? ''), { tokenUse: TOKEN_USE });
    res.json({ valid: true, claims });
  } catch (err) {
    res.json({ valid: false, reason: err.code, message: err.message });
  }
});

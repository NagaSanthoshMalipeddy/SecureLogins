/**
 * Login Lab's own JWTs (HS256, signed with LAB.jwtSecret), used by the
 * "JWT" and "Access + Refresh token" demos.
 *
 * A token carries a `token_use` claim so a token minted for one purpose can't
 * be replayed against an API meant for another.
 */
import { LAB } from '../config.js';
import { signJwt, verifyJwt } from '../shared/jwt.js';

const ISSUER = LAB.origin;
const AUDIENCE = 'login-lab-api';

export function issueLabJwt(user, { expiresInSeconds, tokenUse }) {
  return signJwt(
    {
      iss: ISSUER,
      aud: AUDIENCE,
      sub: user.id,
      username: user.username,
      name: user.displayName,
      token_use: tokenUse,
    },
    { alg: 'HS256', key: LAB.jwtSecret, expiresInSeconds }
  );
}

export async function verifyLabJwt(token, { tokenUse }) {
  const claims = await verifyJwt(token, { algorithms: ['HS256'], key: LAB.jwtSecret, issuer: ISSUER, audience: AUDIENCE });
  if (claims.token_use !== tokenUse) {
    const error = new Error(`Expected a "${tokenUse}" token, got "${claims.token_use}"`);
    error.code = 'wrong_token_use';
    throw error;
  }
  return claims;
}

/**
 * Middleware: requires "Authorization: Bearer <jwt>".
 *
 * Notice there is NO database or session lookup. The signature alone proves
 * the token is genuine; that's what makes JWTs "stateless".
 */
export function requireBearerJwt(tokenUse) {
  return async (req, res, next) => {
    const header = req.get('authorization') ?? '';
    if (!header.startsWith('Bearer ')) {
      res.set('WWW-Authenticate', 'Bearer');
      return res.status(401).json({ error: 'missing_token', message: 'Send the token as: Authorization: Bearer <token>' });
    }
    try {
      req.claims = await verifyLabJwt(header.slice(7), { tokenUse });
      next();
    } catch (err) {
      res.set('WWW-Authenticate', `Bearer error="invalid_token"`);
      res.status(401).json({ error: 'invalid_token', reason: err.code, message: err.message });
    }
  };
}

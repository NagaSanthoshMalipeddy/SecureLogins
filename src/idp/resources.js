/**
 * Protected resources: APIs that require an access token.
 *
 *   GET /userinfo     OIDC standard endpoint: claims about the user (needs `openid`)
 *   GET /api/photos   an example API: the user's photos (needs `photos.read`)
 *
 * The client sends:   Authorization: Bearer <access_token>
 *
 * A resource server only cares about two questions:
 *   1. Is this token valid (exists, not expired)?   -> otherwise 401
 *   2. Does it carry the scope this API requires?   -> otherwise 403
 */
import { Router } from 'express';
import { sha256 } from '../shared/crypto-utils.js';
import { findUserById } from './users.js';
import { accessTokens } from './store.js';
import { allowLabOrigin } from './cors.js';

export const resourcesRouter = Router();

resourcesRouter.options(['/userinfo', '/api/photos'], allowLabOrigin);

function requireScope(scope) {
  return (req, res, next) => {
    const header = req.get('authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const grant = token && accessTokens.get(sha256(token));

    if (!grant) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      return res.status(401).json({ error: 'invalid_token', error_description: 'Missing, unknown, or expired access token' });
    }
    if (!grant.scopes.includes(scope)) {
      res.set('WWW-Authenticate', `Bearer error="insufficient_scope", scope="${scope}"`);
      return res.status(403).json({ error: 'insufficient_scope', error_description: `This API requires the "${scope}" scope` });
    }
    req.grant = grant;
    req.user = findUserById(grant.userId);
    next();
  };
}

resourcesRouter.get('/userinfo', allowLabOrigin, requireScope('openid'), (req, res) => {
  const { user, grant } = req;
  res.json({
    sub: user.id,
    ...(grant.scopes.includes('profile') && { name: user.name, preferred_username: user.username }),
    ...(grant.scopes.includes('email') && { email: user.email, email_verified: true }),
  });
});

resourcesRouter.get('/api/photos', allowLabOrigin, requireScope('photos.read'), (req, res) => {
  res.json({ owner: req.user.username, photos: req.user.photos });
});

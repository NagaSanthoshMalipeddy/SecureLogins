/**
 * CORS (Cross-Origin Resource Sharing).
 *
 * By default a page on http://localhost:3000 may not read responses from
 * http://127.0.0.1:4000. The PKCE demo is a pure browser app that calls
 * MockID's /token, /userinfo and /api/photos directly, so MockID must
 * explicitly allow that origin. Only the exact origin is allowed, never "*".
 */
import { LAB } from '../config.js';

export function allowLabOrigin(req, res, next) {
  if (req.get('origin') === LAB.origin) {
    res.set('Access-Control-Allow-Origin', LAB.origin);
    res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.set('Access-Control-Allow-Methods', 'GET, POST');
    res.set('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204); // preflight request
  next();
}

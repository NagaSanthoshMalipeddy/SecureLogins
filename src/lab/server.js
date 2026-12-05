/**
 * Login Lab: the main learning app. One router per login method; the static
 * pages in ./public are the interactive UI for each.
 */
import express from 'express';
import cookieParser from 'cookie-parser';
import { fileURLToPath } from 'node:url';
import { LAB, IDP, APP_B, CLIENTS } from '../config.js';
import { securityHeaders, jsonErrorHandler } from '../shared/http.js';
import { labSessions } from './sessions.js';
import { passwordRouter } from './methods/password.js';
import { sessionRouter } from './methods/session.js';
import { jwtRouter } from './methods/jwt.js';
import { tokensRouter } from './methods/tokens.js';
import { oauthRouter } from './methods/oauth.js';
import { oidcRouter } from './methods/oidc.js';
import { passkeysRouter } from './methods/passkeys.js';

const publicDir = fileURLToPath(new URL('./public', import.meta.url));

export function createLabApp() {
  const app = express();

  app.use(securityHeaders);
  app.use(express.json());
  app.use(cookieParser());
  app.use(labSessions.middleware); // sets req.session from the lab_sid cookie

  // API responses are personal; never cache them.
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // Public settings the browser-only PKCE demo needs.
  app.get('/api/config', (req, res) => {
    res.json({ idpIssuer: IDP.issuer, spaClientId: CLIENTS.labSpa.clientId, appBOrigin: APP_B.origin, labOrigin: LAB.origin });
  });

  app.use('/api/password', passwordRouter); // 1
  app.use('/api/session', sessionRouter); //   2
  app.use('/api/jwt', jwtRouter); //           3
  app.use('/api/tokens', tokensRouter); //     4
  app.use(oauthRouter); //                     5
  app.use(oidcRouter); //                      6  (7 PKCE runs in the browser: public/js/pages/pkce.js)
  app.use('/api/passkeys', passkeysRouter); // 9  (8 SSO = OIDC + MockID's session, see App B)

  app.use(express.static(publicDir));
  app.use(jsonErrorHandler);

  return app;
}

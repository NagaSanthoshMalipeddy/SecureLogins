/**
 * MockID: a tiny OAuth 2.0 Authorization Server + OpenID Connect Provider.
 *
 * It plays the role that Google, Microsoft Entra ID, Okta or Auth0 play in
 * real life. It is intentionally small, but it implements the real protocol,
 * so you can read every step.
 *
 *   authorize.js   GET /authorize, POST /login, POST /consent   (front channel)
 *   token.js       POST /token                                  (back channel)
 *   resources.js   GET /userinfo, GET /api/photos               (protected APIs)
 *   discovery.js   /.well-known/openid-configuration, /jwks
 *   account.js     GET /, /logout                               (SSO session)
 */
import express from 'express';
import cookieParser from 'cookie-parser';
import { securityHeaders } from '../shared/http.js';
import { ssoSessions } from './store.js';
import { authorizeRouter } from './authorize.js';
import { tokenRouter } from './token.js';
import { resourcesRouter } from './resources.js';
import { discoveryRouter } from './discovery.js';
import { accountRouter } from './account.js';

export function createIdpApp() {
  const app = express();

  app.use(securityHeaders);
  app.use(express.urlencoded({ extended: false })); // HTML forms and /token use form encoding
  app.use(cookieParser());
  app.use(ssoSessions.middleware); // sets req.session from the mockid_sid cookie

  app.use(discoveryRouter);
  app.use(authorizeRouter);
  app.use(tokenRouter);
  app.use(resourcesRouter);
  app.use(accountRouter);

  return app;
}

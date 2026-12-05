/**
 * Central configuration for the three servers in this lab.
 *
 *   Login Lab  (the main app)        http://localhost:3000
 *   App B      (second app for SSO)  http://localhost:3001
 *   MockID     (identity provider)   http://127.0.0.1:4000
 *
 * Why does MockID use 127.0.0.1 instead of localhost?
 *   Browsers scope cookies by HOST NAME, not by port. If the identity provider
 *   also ran on "localhost", its cookies would be sent to the apps too, which
 *   would blur the line between "the app's session" and "the IdP's session".
 *   Using a different host name makes MockID a genuinely separate site, just
 *   like accounts.google.com is separate from the apps that use it.
 */
import { randomBytes } from 'node:crypto';

const randomSecret = () => randomBytes(32).toString('base64url');

export const LAB = {
  port: 3000,
  origin: 'http://localhost:3000',
  // WebAuthn "Relying Party ID" = the domain passkeys are bound to.
  rpId: 'localhost',
  rpName: 'Login Lab',
  // Secret used to sign the lab's own JWTs (HS256). Generated at startup so no
  // secret is ever committed to source control. Override via env if you like.
  jwtSecret: process.env.LAB_JWT_SECRET ?? randomSecret(),
};

export const APP_B = {
  port: 3001,
  origin: 'http://localhost:3001',
};

export const IDP = {
  port: 4000,
  issuer: 'http://127.0.0.1:4000',
};

/**
 * OAuth clients registered at MockID. In real life you register an app in the
 * provider's portal (Google Cloud Console, Entra ID, ...) and receive a
 * client_id and (for server-side apps) a client_secret.
 */
export const CLIENTS = {
  // Confidential client: Login Lab's *server* can keep a secret.
  lab: {
    clientId: 'login-lab',
    clientSecret: process.env.LAB_CLIENT_SECRET ?? randomSecret(),
  },
  // Public client: JavaScript running in the browser cannot keep a secret.
  labSpa: {
    clientId: 'login-lab-spa',
  },
  // Second confidential client, used to demonstrate SSO.
  appB: {
    clientId: 'app-b',
    clientSecret: process.env.APP_B_CLIENT_SECRET ?? randomSecret(),
  },
};

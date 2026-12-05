/**
 * Registered OAuth clients (the apps allowed to use MockID).
 *
 *   confidential  runs on a server and can keep a client_secret
 *   public        runs in a browser or mobile app; anything shipped to the user
 *                 can be extracted, so it has no secret and MUST use PKCE
 *
 * redirectUris is an exact-match allow-list. Without it, an attacker could
 * craft an /authorize link that sends the authorization code to their site.
 */
import { LAB, APP_B, CLIENTS } from '../config.js';
import { safeEqual } from '../shared/crypto-utils.js';

/** Human-readable descriptions shown on the consent screen. */
export const SCOPES = {
  openid: 'Sign you in (share your user ID)',
  profile: 'See your name and username',
  email: 'See your email address',
  'photos.read': 'View your photos',
};

const IDENTITY_SCOPES = ['openid', 'profile', 'email'];

const clients = [
  {
    clientId: CLIENTS.lab.clientId,
    clientSecret: CLIENTS.lab.clientSecret,
    type: 'confidential',
    name: 'Login Lab',
    redirectUris: [`${LAB.origin}/oauth/callback`, `${LAB.origin}/oidc/callback`],
    postLogoutRedirectUris: [`${LAB.origin}/oidc.html`, `${LAB.origin}/sso.html`],
    allowedScopes: [...IDENTITY_SCOPES, 'photos.read'],
    // First-party apps (owned by the same company as the IdP) are trusted to
    // receive basic identity without a consent screen. Access to photos still
    // requires the user's explicit consent.
    preApprovedScopes: IDENTITY_SCOPES,
  },
  {
    clientId: CLIENTS.labSpa.clientId,
    type: 'public',
    name: 'Login Lab (browser app)',
    redirectUris: [`${LAB.origin}/pkce.html`],
    postLogoutRedirectUris: [`${LAB.origin}/pkce.html`],
    allowedScopes: [...IDENTITY_SCOPES, 'photos.read'],
    preApprovedScopes: IDENTITY_SCOPES,
  },
  {
    clientId: CLIENTS.appB.clientId,
    clientSecret: CLIENTS.appB.clientSecret,
    type: 'confidential',
    name: 'App B',
    redirectUris: [`${APP_B.origin}/callback`],
    postLogoutRedirectUris: [`${APP_B.origin}/`],
    allowedScopes: IDENTITY_SCOPES,
    preApprovedScopes: IDENTITY_SCOPES,
  },
];

export function findClient(clientId) {
  return clients.find((client) => client.clientId === clientId);
}

export function verifyClientSecret(client, secret) {
  return client.type === 'confidential' && typeof secret === 'string' && safeEqual(secret, client.clientSecret);
}

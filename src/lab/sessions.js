/**
 * Login Lab's session store. Used by every method that ends in "you are now
 * logged in to Login Lab": session login, OIDC, passkeys. See
 * src/shared/session-store.js for how it works.
 */
import { createSessionStore } from '../shared/session-store.js';

export const labSessions = createSessionStore({ cookieName: 'lab_sid' });

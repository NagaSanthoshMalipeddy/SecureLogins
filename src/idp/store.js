/**
 * MockID's server-side state.
 */
import { MemoryStore } from '../shared/memory-store.js';
import { createSessionStore } from '../shared/session-store.js';

/**
 * The SSO session: MockID's OWN login cookie. Once it exists, any app that
 * sends you to MockID gets you back immediately, without a password prompt.
 * That is all "Single Sign-On" really is.
 */
export const ssoSessions = createSessionStore({ cookieName: 'mockid_sid', idleTimeoutMs: 8 * 60 * 60_000 });

/** /authorize requests waiting for the user to log in or give consent. */
export const pendingRequests = new MemoryStore();

/** Authorization codes: one-time, short-lived (60s), bound to client + redirect_uri + PKCE challenge. */
export const authorizationCodes = new MemoryStore();

/** Access tokens: opaque random strings, stored by their SHA-256 hash. */
export const accessTokens = new MemoryStore();

/** Which scopes each user has granted to each client: "userId|clientId" -> Set(scopes). */
export const consents = new Map();

/**
 * Login Lab's own user database (in memory).
 *
 * A user can have a password, passkeys, or both:
 *   { id, username, displayName, passwordHash | null, passkeys: [...] }
 */
import { randomUUID } from 'node:crypto';
import { hashPassword, verifyPassword, DUMMY_HASH } from '../shared/password.js';
import { HttpError } from '../shared/http.js';

const users = new Map(); // id -> user

// --- Brute-force protection ---------------------------------------------------
// After 5 wrong passwords for a username, lock it for 60 seconds. Real systems
// also rate-limit per IP address and may add CAPTCHAs or MFA challenges.
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 60_000;
const failedLogins = new Map(); // username -> { count, lockedUntil }

export const normalizeUsername = (username) => String(username ?? '').trim().toLowerCase();

export async function createUser({ username, password = null, displayName, id = randomUUID() }) {
  const name = normalizeUsername(username);
  if (!/^[a-z0-9_.-]{3,32}$/.test(name)) {
    throw new HttpError(400, 'invalid_username', 'Username must be 3-32 characters: letters, digits, . _ -');
  }
  if (findUserByUsername(name)) throw new HttpError(409, 'username_taken', 'That username is already taken');
  if (password !== null && String(password).length < 8) {
    throw new HttpError(400, 'weak_password', 'Password must be at least 8 characters');
  }

  const user = {
    id,
    username: name,
    displayName: String(displayName ?? '').trim() || name,
    passwordHash: password === null ? null : await hashPassword(String(password)),
    passkeys: [],
    createdAt: new Date().toISOString(),
  };
  users.set(user.id, user);
  return user;
}

export function findUserById(id) {
  return users.get(id);
}

export function findUserByUsername(username) {
  const name = normalizeUsername(username);
  return [...users.values()].find((user) => user.username === name);
}

export function findUserByPasskeyId(credentialId) {
  for (const user of users.values()) {
    const passkey = user.passkeys.find((p) => p.id === credentialId);
    if (passkey) return { user, passkey };
  }
  return null;
}

/** The safe subset of a user that we put in sessions and API responses. */
export function toPublicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    source: 'local',
    hasPassword: Boolean(user.passwordHash),
    passkeyCount: user.passkeys.length,
  };
}

/**
 * Password-based authentication: the building block for the session, JWT and
 * refresh-token demos. Returns the user or throws an HttpError.
 *
 * Note the single, vague error message. Saying "unknown user" vs "wrong
 * password" would let attackers find out which usernames exist.
 */
export async function authenticateWithPassword(username, password) {
  const name = normalizeUsername(username);

  const record = failedLogins.get(name);
  if (record?.lockedUntil > Date.now()) {
    const seconds = Math.ceil((record.lockedUntil - Date.now()) / 1000);
    throw new HttpError(429, 'too_many_attempts', `Too many failed attempts. Try again in ${seconds}s.`);
  }

  const user = findUserByUsername(name);
  // Always run the (slow) hash check, even for unknown users, so timing
  // doesn't reveal whether the username exists.
  const valid = await verifyPassword(String(password ?? ''), user?.passwordHash ?? DUMMY_HASH);

  if (!user || !valid) {
    const count = (record?.count ?? 0) + 1;
    failedLogins.set(name, { count, lockedUntil: count >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCKOUT_MS : 0 });
    throw new HttpError(401, 'invalid_credentials', 'Invalid username or password');
  }

  failedLogins.delete(name);
  return user;
}

/** What the "database" actually stores. For the learning UI only. */
export function listUsersForDebug() {
  return [...users.values()].map((user) => ({
    username: user.username,
    displayName: user.displayName,
    passwordHash: user.passwordHash,
    passkeys: user.passkeys.map((p) => ({ credentialId: `${p.id.slice(0, 12)}…`, counter: p.counter })),
  }));
}

// Seed a demo account.
await createUser({ username: 'alice', password: 'password123', displayName: 'Alice (Login Lab account)' });

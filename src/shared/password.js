/**
 * Password hashing.
 *
 * NEVER store passwords. Store a *slow, salted hash* of the password instead.
 *   - salt:  random bytes per user, so two users with the same password get
 *            different hashes and pre-computed "rainbow tables" are useless.
 *   - slow:  scrypt is deliberately expensive (CPU + memory), which makes
 *            brute-forcing a stolen database very costly. Fast hashes such as
 *            SHA-256 or MD5 are the WRONG tool for passwords.
 *
 * Node ships scrypt built in. bcrypt and argon2id are equally good choices.
 *
 * Stored format:  scrypt$<salt>$<hash>   (both base64url)
 */
import { scrypt, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);
const KEY_LENGTH = 64;
const SALT_LENGTH = 16;

export async function hashPassword(password) {
  const salt = randomBytes(SALT_LENGTH);
  const hash = await scryptAsync(password, salt, KEY_LENGTH);
  return `scrypt$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export async function verifyPassword(password, storedHash) {
  const [algorithm, saltB64, hashB64] = String(storedHash).split('$');
  if (algorithm !== 'scrypt' || !saltB64 || !hashB64) return false;

  const expected = Buffer.from(hashB64, 'base64url');
  const actual = await scryptAsync(password, Buffer.from(saltB64, 'base64url'), expected.length);

  // Constant-time comparison: a normal `===` stops at the first differing byte,
  // which leaks timing information an attacker could measure.
  return timingSafeEqual(actual, expected);
}

/**
 * A hash of a random password. When a login names a user that does not exist,
 * we still verify against this so the response takes the same time. Otherwise
 * attackers could discover valid usernames by timing the response.
 */
export const DUMMY_HASH = await hashPassword(randomBytes(16).toString('hex'));

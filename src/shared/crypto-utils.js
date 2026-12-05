/**
 * Small crypto helpers used across the lab.
 */
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';

/** Unguessable random string (default 256 bits). Used for session IDs, codes, state, ... */
export function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}

/** SHA-256 as base64url. We store hashes of tokens, never the tokens themselves. */
export function sha256(value) {
  return createHash('sha256').update(value).digest('base64url');
}

/** Compare two strings in constant time. */
export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

/**
 * PKCE (Proof Key for Code Exchange, RFC 7636)
 *
 *   code_verifier   random secret created by the client, kept private
 *   code_challenge  BASE64URL(SHA256(code_verifier)), sent in the /authorize request
 *
 * Later the client must present the original verifier at /token. Someone who
 * steals the authorization code cannot use it without the verifier.
 */
export function createCodeVerifier() {
  return randomToken(32); // 43 characters, within the spec's 43..128 range
}

export function createCodeChallenge(codeVerifier) {
  return sha256(codeVerifier);
}

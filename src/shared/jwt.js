/**
 * A tiny, readable JWT implementation (no library) so you can see exactly what
 * a JSON Web Token is. In production use a well-tested library such as `jose`.
 *
 * A JWT is three base64url strings joined by dots:
 *
 *     header.payload.signature
 *
 *   header    {"alg":"HS256","typ":"JWT"}            how it was signed
 *   payload   {"sub":"42","exp":1700000000,...}      the "claims"
 *   signature sign(header + "." + payload, key)       proves nobody changed it
 *
 * IMPORTANT: the payload is only *encoded*, not encrypted. Anyone holding the
 * token can read it. Never put secrets in a JWT.
 *
 * Two signing algorithms are supported:
 *   HS256  HMAC + SHA-256 with ONE shared secret. Whoever can verify can also
 *          sign, so only use it when the same party issues and checks tokens.
 *   RS256  RSA + SHA-256 with a private/public key pair. The issuer signs with
 *          the private key; anyone can verify with the public key. This is
 *          what identity providers use for OIDC ID tokens.
 */
import { createHmac, createSign, createVerify, timingSafeEqual } from 'node:crypto';

export class JwtError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'JwtError';
    this.code = code;
  }
}

const encodeJson = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const decodeJson = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
const nowInSeconds = () => Math.floor(Date.now() / 1000);

function createSignature(alg, signingInput, key) {
  switch (alg) {
    case 'HS256':
      return createHmac('sha256', key).update(signingInput).digest();
    case 'RS256':
      return createSign('RSA-SHA256').update(signingInput).sign(key);
    default:
      throw new JwtError('unsupported_alg', `Unsupported algorithm: ${alg}`);
  }
}

function isSignatureValid(alg, signingInput, signature, key) {
  switch (alg) {
    case 'HS256': {
      const expected = createHmac('sha256', key).update(signingInput).digest();
      return expected.length === signature.length && timingSafeEqual(expected, signature);
    }
    case 'RS256':
      return createVerify('RSA-SHA256').update(signingInput).verify(key, signature);
    default:
      return false;
  }
}

/**
 * @param {object} claims         payload claims (sub, name, aud, ...)
 * @param {object} options
 * @param {'HS256'|'RS256'} options.alg
 * @param {string|import('node:crypto').KeyObject} options.key  secret or private key
 * @param {number} [options.expiresInSeconds]
 * @param {string} [options.kid]  key id, tells verifiers which public key to use
 */
export function signJwt(claims, { alg, key, expiresInSeconds, kid, typ = 'JWT' }) {
  const header = { alg, typ, ...(kid && { kid }) };
  const iat = nowInSeconds();
  const payload = {
    iat,
    ...claims,
    ...(expiresInSeconds && { exp: iat + expiresInSeconds }),
  };

  const signingInput = `${encodeJson(header)}.${encodeJson(payload)}`;
  const signature = createSignature(alg, signingInput, key).toString('base64url');
  return `${signingInput}.${signature}`;
}

/** Read a JWT WITHOUT verifying it. Only for display/debugging! */
export function decodeJwt(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new JwtError('malformed', 'A JWT must have 3 parts');
  return { header: decodeJson(parts[0]), payload: decodeJson(parts[1]), signature: parts[2] };
}

/**
 * Verify a JWT and return its payload. Throws JwtError if anything is wrong.
 *
 * @param {string} token
 * @param {object} options
 * @param {string[]} options.algorithms  allow-list of algorithms. Never trust the
 *        token's own "alg" header blindly: attackers can set it to "none" or
 *        switch RS256 -> HS256 ("algorithm confusion").
 * @param {*|function(header): *} options.key  key, or a function that picks the
 *        key from the header (e.g. looks up `kid` in a JWKS).
 * @param {string} [options.issuer]    expected `iss`
 * @param {string} [options.audience]  expected `aud`
 * @param {number} [options.clockToleranceSeconds]
 */
export async function verifyJwt(token, { algorithms, key, issuer, audience, clockToleranceSeconds = 5 }) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new JwtError('malformed', 'A JWT must have 3 parts');
  const [headerB64, payloadB64, signatureB64] = parts;

  let header, payload;
  try {
    header = decodeJson(headerB64);
    payload = decodeJson(payloadB64);
  } catch {
    throw new JwtError('malformed', 'Header or payload is not valid JSON');
  }

  // 1. Is the algorithm one we expect?
  if (!algorithms.includes(header.alg)) {
    throw new JwtError('invalid_alg', `Algorithm "${header.alg}" is not allowed`);
  }

  // 2. Is the signature valid? (proves the token was issued by the key holder
  //    and that not a single character was changed since)
  const verificationKey = typeof key === 'function' ? await key(header) : key;
  if (!verificationKey) throw new JwtError('unknown_key', 'No key found to verify this token');
  const signature = Buffer.from(signatureB64, 'base64url');
  if (!isSignatureValid(header.alg, `${headerB64}.${payloadB64}`, signature, verificationKey)) {
    throw new JwtError('invalid_signature', 'Signature does not match');
  }

  // 3. Are the claims acceptable? A correctly signed token can still be expired
  //    or meant for someone else.
  const now = nowInSeconds();
  if (payload.exp !== undefined && now > payload.exp + clockToleranceSeconds) {
    throw new JwtError('expired', 'Token has expired');
  }
  if (payload.nbf !== undefined && now + clockToleranceSeconds < payload.nbf) {
    throw new JwtError('not_yet_valid', 'Token is not valid yet');
  }
  if (issuer !== undefined && payload.iss !== issuer) {
    throw new JwtError('invalid_issuer', `Expected issuer ${issuer}`);
  }
  if (audience !== undefined) {
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audiences.includes(audience)) throw new JwtError('invalid_audience', `Expected audience ${audience}`);
  }

  return payload;
}

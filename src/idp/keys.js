/**
 * MockID's signing key pair.
 *
 * ID tokens are signed with the PRIVATE key (kept secret here). Apps verify
 * them with the PUBLIC key, which MockID publishes as a JWKS (JSON Web Key Set)
 * at /jwks. The `kid` (key id) in each token header says which key was used,
 * which lets a provider rotate keys without breaking anyone.
 *
 * A new key pair is generated at every start, so tokens from a previous run
 * stop verifying, a nice demonstration of why the signature matters.
 */
import { generateKeyPairSync } from 'node:crypto';
import { randomToken } from '../shared/crypto-utils.js';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

export const signingKey = {
  kid: randomToken(8),
  alg: 'RS256',
  privateKey,
};

export const jwks = {
  keys: [{ ...publicKey.export({ format: 'jwk' }), kid: signingKey.kid, alg: 'RS256', use: 'sig' }],
};

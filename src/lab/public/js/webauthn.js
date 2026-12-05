/**
 * The browser half of WebAuthn.
 *
 * The server sends options as JSON with binary fields (challenge, user.id,
 * credential ids) encoded as base64url. The WebAuthn API wants ArrayBuffers,
 * and returns ArrayBuffers that we must encode again to send back. That
 * conversion is all this file does around the two real calls:
 *
 *   navigator.credentials.create({ publicKey })   register
 *   navigator.credentials.get({ publicKey })      sign in
 */
import { base64UrlToBytes as toBytes, bytesToBase64Url as toB64 } from './common.js';

export const isWebAuthnSupported = () => typeof window.PublicKeyCredential === 'function';

export async function createPasskey(options) {
  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      user: { ...options.user, id: toBytes(options.user.id) },
      excludeCredentials: (options.excludeCredentials ?? []).map((c) => ({ ...c, id: toBytes(c.id) })),
    },
  });

  return {
    id: credential.id,
    rawId: toB64(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toB64(credential.response.clientDataJSON),
      attestationObject: toB64(credential.response.attestationObject), // contains the PUBLIC key
      transports: credential.response.getTransports?.() ?? [],
    },
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
  };
}

export async function getPasskeyAssertion(options) {
  const credential = await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      allowCredentials: (options.allowCredentials ?? []).map((c) => ({ ...c, id: toBytes(c.id) })),
    },
  });

  return {
    id: credential.id,
    rawId: toB64(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toB64(credential.response.clientDataJSON),
      authenticatorData: toB64(credential.response.authenticatorData),
      signature: toB64(credential.response.signature), // made with the PRIVATE key, which never leaves the device
      userHandle: credential.response.userHandle ? toB64(credential.response.userHandle) : undefined,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
  };
}

/** Decode clientDataJSON so we can show what the browser actually signed. */
export function decodeClientData(base64url) {
  return JSON.parse(new TextDecoder().decode(toBytes(base64url)));
}

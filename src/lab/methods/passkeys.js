/**
 * 9. PASSKEYS (WebAuthn): passwordless, phishing-resistant login
 *
 * Instead of a shared secret (password), the user's device creates a KEY PAIR
 * for this site. The private key never leaves the device (phone, laptop TPM,
 * security key, password manager). The server only stores the PUBLIC key.
 *
 * REGISTRATION ("create a passkey")
 *   1. server -> browser: options + random challenge
 *   2. browser: navigator.credentials.create() -> device asks for fingerprint /
 *      face / PIN, generates a key pair bound to "localhost"
 *   3. browser -> server: public key + signed challenge
 *   4. server verifies, stores { credentialId, publicKey, counter }
 *
 * LOGIN ("use a passkey")
 *   1. server -> browser: random challenge
 *   2. browser: navigator.credentials.get() -> device signs the challenge
 *   3. server verifies the signature with the stored public key
 *
 * Why it's phishing-resistant: the browser binds each passkey to the site's
 * domain (the RP ID). A fake site at evil.example simply cannot ask for it.
 * Why a breach is harmless: the server holds only public keys.
 *
 * The cryptographic verification (CBOR/COSE parsing, signature checks) is
 * done by @simplewebauthn/server.
 *
 *   POST /api/passkeys/register/options
 *   POST /api/passkeys/register/verify
 *   POST /api/passkeys/login/options
 *   POST /api/passkeys/login/verify
 *   GET  /api/passkeys/mine
 */
import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { LAB } from '../../config.js';
import { HttpError } from '../../shared/http.js';
import { MemoryStore } from '../../shared/memory-store.js';
import { randomToken } from '../../shared/crypto-utils.js';
import { createUser, findUserById, findUserByUsername, findUserByPasskeyId, normalizeUsername, toPublicUser } from '../users.js';
import { labSessions } from '../sessions.js';

const CEREMONY_COOKIE = 'lab_webauthn';
const CEREMONY_TTL_MS = 5 * 60_000;
const ceremonyCookieOptions = { httpOnly: true, sameSite: 'strict', secure: false, path: '/api/passkeys', maxAge: CEREMONY_TTL_MS };

/** Pending challenges: ceremonyId -> { type, challenge, ... }. Each is single-use. */
const ceremonies = new MemoryStore();

function beginCeremony(res, data) {
  const ceremonyId = randomToken(16);
  ceremonies.set(ceremonyId, data, CEREMONY_TTL_MS);
  res.cookie(CEREMONY_COOKIE, ceremonyId, ceremonyCookieOptions);
}

function takeCeremony(req, res, type) {
  const ceremony = ceremonies.take(req.cookies[CEREMONY_COOKIE] ?? '');
  res.clearCookie(CEREMONY_COOKIE, ceremonyCookieOptions);
  if (!ceremony || ceremony.type !== type) {
    throw new HttpError(400, 'no_challenge', 'No pending challenge (expired or already used). Start again.');
  }
  return ceremony;
}

export const passkeysRouter = Router();

// --- Registration ------------------------------------------------------------

passkeysRouter.post('/register/options', async (req, res) => {
  // If you're logged in with a local account, the passkey is added to it.
  // Otherwise we create a NEW passwordless account. We never attach a passkey
  // to an existing account without proof you own it: that would let anyone
  // add their passkey to your account.
  let target;
  const sessionUser = req.session?.user?.source === 'local' ? findUserById(req.session.user.id) : null;
  if (sessionUser) {
    target = { userId: sessionUser.id, username: sessionUser.username, displayName: sessionUser.displayName, isNewUser: false };
  } else {
    const username = normalizeUsername(req.body?.username);
    if (!username) throw new HttpError(400, 'missing_username', 'Choose a username for your new passwordless account');
    if (findUserByUsername(username)) {
      throw new HttpError(409, 'username_taken', 'That username exists. Log in with its password first (Session page) to add a passkey to it.');
    }
    target = { userId: randomUUID(), username, displayName: req.body?.displayName || username, isNewUser: true };
  }

  const existing = sessionUser?.passkeys ?? [];
  const options = await generateRegistrationOptions({
    rpName: LAB.rpName,
    rpID: LAB.rpId,
    userID: new TextEncoder().encode(target.userId),
    userName: target.username,
    userDisplayName: target.displayName,
    attestationType: 'none', // we don't need proof of the authenticator's make/model
    excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports })), // no duplicates on one device
    authenticatorSelection: {
      residentKey: 'required', // a "discoverable" credential = a passkey (login without typing a username)
      userVerification: 'preferred', // ask for biometrics/PIN when available
    },
  });

  beginCeremony(res, { type: 'registration', challenge: options.challenge, ...target });
  res.json(options);
});

passkeysRouter.post('/register/verify', async (req, res) => {
  const ceremony = takeCeremony(req, res, 'registration');

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: ceremony.challenge,
      expectedOrigin: LAB.origin,
      expectedRPID: LAB.rpId,
      requireUserVerification: false,
    });
  } catch (err) {
    throw new HttpError(400, 'verification_failed', err.message);
  }
  if (!verification.verified) throw new HttpError(400, 'verification_failed', 'Registration could not be verified');

  const user = ceremony.isNewUser
    ? await createUser({ id: ceremony.userId, username: ceremony.username, displayName: ceremony.displayName })
    : findUserById(ceremony.userId);

  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  user.passkeys.push({
    id: credential.id,
    publicKey: credential.publicKey, // the ONLY key material the server ever stores
    counter: credential.counter,
    transports: credential.transports,
    deviceType: credentialDeviceType, // "multiDevice" = synced passkey (iCloud, Google, ...)
    backedUp: credentialBackedUp,
    createdAt: new Date().toISOString(),
  });

  labSessions.start(req, res, { user: toPublicUser(user), method: 'passkey' });
  res.json({ verified: true, user: toPublicUser(user), message: 'Passkey saved. Only its public key is stored on the server.' });
});

// --- Authentication ----------------------------------------------------------

passkeysRouter.post('/login/options', async (req, res) => {
  const options = await generateAuthenticationOptions({
    rpID: LAB.rpId,
    userVerification: 'preferred',
    // allowCredentials left empty: the browser offers every passkey it has for
    // this site, so the user doesn't even need to type a username.
  });
  beginCeremony(res, { type: 'authentication', challenge: options.challenge });
  res.json(options);
});

passkeysRouter.post('/login/verify', async (req, res) => {
  const ceremony = takeCeremony(req, res, 'authentication');

  const found = findUserByPasskeyId(req.body?.id);
  if (!found) throw new HttpError(400, 'unknown_passkey', 'This passkey is not registered here (the server may have restarted)');
  const { user, passkey } = found;

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: ceremony.challenge,
      expectedOrigin: LAB.origin,
      expectedRPID: LAB.rpId,
      credential: { id: passkey.id, publicKey: passkey.publicKey, counter: passkey.counter, transports: passkey.transports },
      requireUserVerification: false,
    });
  } catch (err) {
    throw new HttpError(400, 'verification_failed', err.message);
  }
  if (!verification.verified) throw new HttpError(400, 'verification_failed', 'Signature check failed');

  // The signature counter helps detect cloned authenticators (synced passkeys usually report 0).
  passkey.counter = verification.authenticationInfo.newCounter;
  passkey.lastUsedAt = new Date().toISOString();

  labSessions.start(req, res, { user: toPublicUser(user), method: 'passkey' });
  res.json({ verified: true, user: toPublicUser(user), message: 'Signed in with a passkey. No password involved.' });
});

passkeysRouter.get('/mine', labSessions.requireSession, (req, res) => {
  const user = req.session.user.source === 'local' ? findUserById(req.session.user.id) : null;
  res.json(
    (user?.passkeys ?? []).map((p) => ({
      credentialId: `${p.id.slice(0, 16)}…`,
      deviceType: p.deviceType,
      backedUp: p.backedUp,
      counter: p.counter,
      createdAt: p.createdAt,
      lastUsedAt: p.lastUsedAt ?? null,
    }))
  );
});

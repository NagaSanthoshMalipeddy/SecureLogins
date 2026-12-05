/**
 * End-to-end tests: every login method, driven through real HTTP against the
 * three running servers. Reading these is also a good way to see each flow as
 * a plain sequence of requests.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAll } from '../src/start.js';
import { LAB, APP_B, IDP, CLIENTS } from '../src/config.js';
import { createCodeVerifier, createCodeChallenge } from '../src/shared/crypto-utils.js';
import { TestBrowser, extractRequestId } from './helpers/test-browser.js';
import { SoftAuthenticator } from './helpers/soft-authenticator.js';

const ALICE = { username: 'alice', password: 'password123' };
let servers;

before(async () => {
  servers = await startAll();
});
after(async () => {
  await servers?.close();
});

/** Log in at MockID when its login page is shown; returns the response after POST /login. */
async function loginAtMockId(browser, loginPageHtml, credentials = ALICE) {
  const requestId = extractRequestId(loginPageHtml);
  assert.ok(requestId !== undefined, 'expected the MockID login page');
  return browser.request(`${IDP.issuer}/login`, { method: 'POST', form: { requestId, ...credentials } });
}

// ---------------------------------------------------------------------------
test('1. password: verifies credentials and stores only a salted hash', async () => {
  const b = new TestBrowser();
  const ok = await b.request(`${LAB.origin}/api/password/login`, { method: 'POST', json: ALICE });
  assert.equal(ok.status, 200);
  assert.equal(b.cookies.size, 0, 'password check alone must not create a session');

  const bad = await b.request(`${LAB.origin}/api/password/login`, { method: 'POST', json: { ...ALICE, password: 'nope' } });
  assert.equal(bad.status, 401);
  assert.equal((await bad.json()).message, 'Invalid username or password');

  const reg = await b.request(`${LAB.origin}/api/password/register`, {
    method: 'POST',
    json: { username: 'carol', password: 'correct horse', displayName: 'Carol' },
  });
  assert.equal(reg.status, 201);
  assert.match((await reg.json()).whatTheDatabaseStores.passwordHash, /^scrypt\$/);

  const weak = await b.request(`${LAB.origin}/api/password/register`, { method: 'POST', json: { username: 'dave', password: 'short' } });
  assert.equal(weak.status, 400);
});

test('1b. password: locks the account after 5 failures', async () => {
  const b = new TestBrowser();
  await b.request(`${LAB.origin}/api/password/register`, { method: 'POST', json: { username: 'erin', password: 'password123' } });
  for (let i = 0; i < 5; i++) {
    await b.request(`${LAB.origin}/api/password/login`, { method: 'POST', json: { username: 'erin', password: 'wrong' } });
  }
  const locked = await b.request(`${LAB.origin}/api/password/login`, { method: 'POST', json: { username: 'erin', password: 'password123' } });
  assert.equal(locked.status, 429);
});

// ---------------------------------------------------------------------------
test('2. session: cookie identifies the user until logout', async () => {
  const b = new TestBrowser();
  assert.equal((await b.request(`${LAB.origin}/api/session/me`)).status, 401);

  const login = await b.request(`${LAB.origin}/api/session/login`, { method: 'POST', json: ALICE });
  assert.equal(login.status, 200);
  assert.match(login.headers.get('set-cookie'), /lab_sid=.+HttpOnly/);
  const firstSid = b.getCookie('localhost', 'lab_sid');

  const me = await b.request(`${LAB.origin}/api/session/me`);
  assert.equal((await me.json()).user.username, 'alice');

  // Logging in again issues a NEW session id (session fixation defence).
  await b.request(`${LAB.origin}/api/session/login`, { method: 'POST', json: ALICE });
  assert.notEqual(b.getCookie('localhost', 'lab_sid'), firstSid);

  await b.request(`${LAB.origin}/api/session/logout`, { method: 'POST' });
  assert.equal((await b.request(`${LAB.origin}/api/session/me`)).status, 401);
});

// ---------------------------------------------------------------------------
test('3. JWT: bearer token works, tampering and alg=none are rejected', async () => {
  const b = new TestBrowser();
  const { token } = await (await b.request(`${LAB.origin}/api/jwt/login`, { method: 'POST', json: ALICE })).json();
  const auth = (t) => ({ headers: { Authorization: `Bearer ${t}` } });

  assert.equal((await b.request(`${LAB.origin}/api/jwt/me`, auth(token))).status, 200);
  assert.equal((await b.request(`${LAB.origin}/api/jwt/me`)).status, 401);

  const [header, payload, signature] = token.split('.');
  const evilPayload = Buffer.from(
    JSON.stringify({ ...JSON.parse(Buffer.from(payload, 'base64url')), name: 'admin' })
  ).toString('base64url');
  const tampered = await b.request(`${LAB.origin}/api/jwt/me`, auth(`${header}.${evilPayload}.${signature}`));
  assert.equal(tampered.status, 401);
  assert.equal((await tampered.json()).reason, 'invalid_signature');

  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const verify = await b.request(`${LAB.origin}/api/jwt/verify`, { method: 'POST', json: { token: `${noneHeader}.${payload}.` } });
  assert.equal((await verify.json()).reason, 'invalid_alg');
});

// ---------------------------------------------------------------------------
test('4. access + refresh: rotation and reuse detection', async () => {
  const b = new TestBrowser();
  const login = await (await b.request(`${LAB.origin}/api/tokens/login`, { method: 'POST', json: ALICE })).json();
  assert.equal(login.expires_in, 30);
  const firstRefresh = b.getCookie('localhost', 'lab_rt');
  assert.ok(firstRefresh);

  const me = await b.request(`${LAB.origin}/api/tokens/me`, { headers: { Authorization: `Bearer ${login.access_token}` } });
  assert.equal(me.status, 200);

  const refreshed = await b.request(`${LAB.origin}/api/tokens/refresh`, { method: 'POST' });
  assert.equal(refreshed.status, 200);
  const secondRefresh = b.getCookie('localhost', 'lab_rt');
  assert.notEqual(secondRefresh, firstRefresh, 'refresh token must rotate');

  // An attacker replays the OLD refresh token...
  const attacker = new TestBrowser();
  attacker.setCookie('localhost', 'lab_rt', firstRefresh);
  const replay = await attacker.request(`${LAB.origin}/api/tokens/refresh`, { method: 'POST' });
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, 'refresh_token_reused');

  // ...which revokes the whole family, including the legitimate new token.
  const legit = await b.request(`${LAB.origin}/api/tokens/refresh`, { method: 'POST' });
  assert.equal(legit.status, 401);
});

// ---------------------------------------------------------------------------
test('5. OAuth 2.0: delegated access to photos with consent', async () => {
  const b = new TestBrowser();

  const notLoggedIn = await b.request(`${LAB.origin}/oauth/start`);
  assert.match(notLoggedIn.headers.get('location'), /^\/oauth\.html\?error=/);

  await b.request(`${LAB.origin}/api/session/login`, { method: 'POST', json: ALICE });
  const { res: loginPage } = await b.follow(`${LAB.origin}/oauth/start`);
  const afterLogin = await loginAtMockId(b, await loginPage.text());

  const consentHtml = await afterLogin.text();
  assert.match(consentHtml, /View your photos/);
  const consent = await b.request(`${IDP.issuer}/consent`, {
    method: 'POST',
    form: { requestId: extractRequestId(consentHtml), decision: 'approve' },
  });
  const { url } = await b.follow(consent.headers.get('location'));
  assert.equal(url, `${LAB.origin}/oauth.html?connected=1`);

  const status = await (await b.request(`${LAB.origin}/api/oauth/status`)).json();
  assert.equal(status.connected, true);
  assert.equal(status.receivedIdToken, false, 'plain OAuth must not return an ID token');

  const photos = await (await b.request(`${LAB.origin}/api/oauth/photos`)).json();
  assert.equal(photos.result.photos.length, 3);
});

test('5b. OAuth 2.0: denying consent returns access_denied', async () => {
  const b = new TestBrowser();
  await b.request(`${LAB.origin}/api/session/login`, { method: 'POST', json: ALICE });
  const { res: loginPage } = await b.follow(`${LAB.origin}/oauth/start`);
  // Bob (alice already consented in the previous test, and MockID remembers that)
  const bob = { username: 'bob', password: 'password123' };
  const consentHtml = await (await loginAtMockId(b, await loginPage.text(), bob)).text();
  const deny = await b.request(`${IDP.issuer}/consent`, {
    method: 'POST',
    form: { requestId: extractRequestId(consentHtml), decision: 'deny' },
  });
  const { url } = await b.follow(deny.headers.get('location'));
  assert.match(url, /oauth\.html\?error=access_denied/);
});

// ---------------------------------------------------------------------------
test('6 + 8. OIDC login, then SSO into App B, then single logout at MockID', async () => {
  const b = new TestBrowser();

  // Login Lab: Sign in with MockID
  const start = await b.request(`${LAB.origin}/oidc/start`);
  const authorizeUrl = new URL(start.headers.get('location'));
  assert.equal(authorizeUrl.origin, IDP.issuer);
  assert.equal(authorizeUrl.searchParams.get('code_challenge_method'), 'S256');
  assert.ok(authorizeUrl.searchParams.get('nonce'));

  const loginPage = await b.request(authorizeUrl.href);
  const afterLogin = await loginAtMockId(b, await loginPage.text());
  const { url } = await b.follow(afterLogin.headers.get('location'));
  assert.equal(url, `${LAB.origin}/oidc.html`);

  const me = await (await b.request(`${LAB.origin}/api/oidc/me`)).json();
  assert.equal(me.user.username, 'alice');
  assert.equal(me.idTokenDecoded.header.alg, 'RS256');
  assert.equal(me.idTokenDecoded.payload.aud, CLIENTS.lab.clientId);
  assert.equal(me.userinfo.email, 'alice@example.com');

  // App B: no password prompt thanks to MockID's session
  await new Promise((r) => setTimeout(r, 1100)); // make auth_time clearly older than the new login
  const { res: appBHome, url: appBUrl } = await b.follow(`${APP_B.origin}/login`);
  assert.equal(appBUrl, `${APP_B.origin}/`);
  assert.match(await appBHome.text(), /Single sign-on!/);

  // prompt=login forces re-authentication even with an SSO session
  const forced = await b.follow(`${LAB.origin}/oidc/start?prompt=login`);
  assert.ok(extractRequestId(await forced.res.text()), 'prompt=login must show the login page');

  // Log out everywhere: Login Lab + MockID
  const { url: afterLogout } = await b.follow(`${LAB.origin}/oidc/logout`);
  assert.equal(afterLogout, `${LAB.origin}/oidc.html`);
  assert.equal((await b.request(`${LAB.origin}/api/session/me`)).status, 401);
  const again = await b.follow(`${APP_B.origin}/login`);
  assert.ok(extractRequestId(await again.res.text()), 'MockID session must be gone');
});

test('6b. OIDC callback rejects a forged state', async () => {
  const b = new TestBrowser();
  await b.request(`${LAB.origin}/oidc/start`); // sets the state cookie
  const forged = await b.request(`${LAB.origin}/oidc/callback?code=abc&state=attacker`);
  const error = new URL(forged.headers.get('location'), LAB.origin).searchParams.get('error');
  assert.match(error, /State mismatch/);
});

// ---------------------------------------------------------------------------
test('7. Authorization Code + PKCE (public client, no secret)', async () => {
  const b = new TestBrowser();
  const verifier = createCodeVerifier();
  const authorizeUrl = (challenge) =>
    `${IDP.issuer}/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: CLIENTS.labSpa.clientId,
      redirect_uri: `${LAB.origin}/pkce.html`,
      scope: 'openid profile photos.read',
      state: 'xyz',
      ...(challenge && { code_challenge: challenge, code_challenge_method: 'S256' }),
    })}`;
  const exchange = (code, codeVerifier) =>
    b.request(`${IDP.issuer}/token`, {
      method: 'POST',
      headers: { Origin: LAB.origin },
      form: {
        grant_type: 'authorization_code',
        client_id: CLIENTS.labSpa.clientId,
        redirect_uri: `${LAB.origin}/pkce.html`,
        code,
        code_verifier: codeVerifier,
      },
    });

  // Public clients MUST use PKCE
  const noPkce = await b.request(authorizeUrl());
  assert.match(noPkce.headers.get('location'), /error=invalid_request/);

  // Unregistered redirect_uri: error page, no redirect
  const evil = await b.request(authorizeUrl(createCodeChallenge(verifier)).replace('pkce.html', 'evil.html'));
  assert.equal(evil.status, 400);

  // Log in + consent
  const loginPage = await b.request(authorizeUrl(createCodeChallenge(verifier)));
  const consentHtml = await (await loginAtMockId(b, await loginPage.text())).text();
  const consent = await b.request(`${IDP.issuer}/consent`, {
    method: 'POST',
    form: { requestId: extractRequestId(consentHtml), decision: 'approve' },
  });
  const code1 = new URL(consent.headers.get('location')).searchParams.get('code');

  // Attacker who stole the code but not the verifier: rejected
  const wrong = await exchange(code1, createCodeVerifier());
  assert.equal(wrong.status, 400);
  assert.match((await wrong.json()).error_description, /PKCE/);

  // Fresh code (SSO + consent remembered: immediate redirect), correct verifier
  const again = await b.request(authorizeUrl(createCodeChallenge(verifier)));
  const code2 = new URL(again.headers.get('location')).searchParams.get('code');
  const ok = await exchange(code2, verifier);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('access-control-allow-origin'), LAB.origin);
  const tokens = await ok.json();
  assert.ok(tokens.id_token);

  // Codes are single-use
  assert.equal((await exchange(code2, verifier)).status, 400);

  const photos = await fetch(`${IDP.issuer}/api/photos`, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  assert.equal(photos.status, 200);
});

// ---------------------------------------------------------------------------
test('9. passkeys: register a passwordless account, then sign in with it', async () => {
  const b = new TestBrowser();
  const authenticator = new SoftAuthenticator({ rpId: LAB.rpId, origin: LAB.origin });

  const regOptions = await (
    await b.request(`${LAB.origin}/api/passkeys/register/options`, { method: 'POST', json: { username: 'frank' } })
  ).json();
  assert.equal(regOptions.rp.id, 'localhost');
  assert.equal(regOptions.authenticatorSelection.residentKey, 'required');

  const registered = await b.request(`${LAB.origin}/api/passkeys/register/verify`, {
    method: 'POST',
    json: authenticator.create(regOptions),
  });
  assert.equal(registered.status, 200, await registered.clone().text());
  assert.equal((await registered.json()).user.hasPassword, false);

  // New browser, no cookies: sign in with only the passkey
  const other = new TestBrowser();
  const loginOptions = await (await other.request(`${LAB.origin}/api/passkeys/login/options`, { method: 'POST' })).json();
  const loggedIn = await other.request(`${LAB.origin}/api/passkeys/login/verify`, {
    method: 'POST',
    json: authenticator.get(loginOptions),
  });
  assert.equal(loggedIn.status, 200, await loggedIn.clone().text());
  const me = await (await other.request(`${LAB.origin}/api/session/me`)).json();
  assert.equal(me.user.username, 'frank');
  assert.equal(me.method, 'passkey');

  // Challenges are single-use: replaying the same assertion fails
  const replay = await other.request(`${LAB.origin}/api/passkeys/login/verify`, {
    method: 'POST',
    json: authenticator.get(loginOptions),
  });
  assert.equal(replay.status, 400);
});

test('9b. passkeys: cannot attach a passkey to someone else\'s existing account', async () => {
  const b = new TestBrowser();
  const res = await b.request(`${LAB.origin}/api/passkeys/register/options`, { method: 'POST', json: { username: 'alice' } });
  assert.equal(res.status, 409);
});

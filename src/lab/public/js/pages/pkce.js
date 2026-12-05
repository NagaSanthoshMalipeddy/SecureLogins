/**
 * A complete OAuth 2.0 / OIDC *public client* in the browser:
 * Authorization Code + PKCE, with no client secret and no help from a backend.
 */
import { $, api, show, flash, logNote, renderJwt, decodeJwt, base64UrlToBytes, bytesToBase64Url, STATIC_MODE } from '../common.js';

const STORAGE_KEY = 'pkce_transaction';
const redirectUri = `${location.origin}/pkce.html`;

// In the static guide there is no server, so use the values the local setup would return.
const STATIC_CONFIG = { idpIssuer: 'http://127.0.0.1:4000', spaClientId: 'login-lab-spa' };
const STATIC_DISCOVERY = { authorization_endpoint: `${STATIC_CONFIG.idpIssuer}/authorize` };

const config = STATIC_MODE ? STATIC_CONFIG : (await api('/api/config')).data;
// Discovery: learn MockID's endpoints from its well-known document.
const discovery = STATIC_MODE
  ? STATIC_DISCOVERY
  : (await api(`${config.idpIssuer}/.well-known/openid-configuration`)).data;
$('#client-id').textContent = config.spaClientId;

let transaction = null; // { codeVerifier, codeChallenge, state, nonce }
let authorizationCode = null;
let tokens = null;

// ---------------------------------------------------------------------------
// Step 1: PKCE pair, using the browser's Web Crypto API
// ---------------------------------------------------------------------------
const randomString = (bytes = 32) => bytesToBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));

async function sha256Base64Url(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return bytesToBase64Url(digest);
}

$('#generate').addEventListener('click', async () => {
  const codeVerifier = randomString(32);
  transaction = {
    codeVerifier,
    codeChallenge: await sha256Base64Url(codeVerifier),
    state: randomString(16),
    nonce: randomString(16),
  };
  show('#pkce-out', {
    code_verifier: `${transaction.codeVerifier}   ← secret, stays in the browser`,
    code_challenge: `${transaction.codeChallenge}   ← SHA-256 of the verifier, goes in the URL`,
    state: transaction.state,
    nonce: transaction.nonce,
  });

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: config.spaClientId,
    redirect_uri: redirectUri,
    scope: 'openid profile email photos.read',
    state: transaction.state,
    nonce: transaction.nonce,
    code_challenge: transaction.codeChallenge,
    code_challenge_method: 'S256',
  });
  transaction.authorizeUrl = `${discovery.authorization_endpoint}?${params}`;
  show('#authorize-url', transaction.authorizeUrl.replaceAll('&', '\n  &'));
  $('#go').disabled = false;
});

// ---------------------------------------------------------------------------
// Step 2: leave the page. sessionStorage survives the round trip (same tab).
// ---------------------------------------------------------------------------
$('#go').addEventListener('click', () => {
  if (STATIC_MODE) {
    return flash('MockID only runs locally. Clone the repo and run npm start to complete the flow.', 'error');
  }
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(transaction));
  logNote('Redirecting to MockID /authorize');
  location.assign(transaction.authorizeUrl);
});

// ---------------------------------------------------------------------------
// Step 3: handle the redirect back (?code=...&state=...)
// ---------------------------------------------------------------------------
const query = new URLSearchParams(location.search);
if (query.has('code') || query.has('error')) {
  transaction = JSON.parse(sessionStorage.getItem(STORAGE_KEY) ?? 'null');
  sessionStorage.removeItem(STORAGE_KEY);
  // Remove the code from the address bar/history so it can't leak or be reused.
  history.replaceState(null, '', 'pkce.html');

  if (query.has('error')) {
    flash(`${query.get('error')}: ${query.get('error_description') ?? ''}`, 'error');
  } else if (!transaction || query.get('state') !== transaction.state) {
    flash('State mismatch: this response is not for a login started in this tab. Rejected.', 'error');
  } else {
    authorizationCode = query.get('code');
    show('#callback-out', {
      code: authorizationCode,
      state: `${query.get('state')}  ✔ matches the state we stored`,
      note: 'The code is one-time and expires in 60s. Exchange it now.',
    });
    show('#pkce-out', { code_verifier: transaction.codeVerifier, code_challenge: transaction.codeChallenge });
    $('#exchange').disabled = false;
  }
}

$('#exchange').addEventListener('click', async () => {
  const verifier = $('#attacker').checked ? randomString(32) : transaction.codeVerifier;
  const { ok, data } = await api(discovery.token_endpoint, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: authorizationCode,
      redirect_uri: redirectUri,
      client_id: config.spaClientId, // public client: identifies itself, no secret
      code_verifier: verifier,
    }),
  });
  $('#exchange').disabled = true; // codes are single-use, even after a failure
  show('#token-out', ok ? data : { ...data, note: 'The code is now burned. Start again from step 1.' });
  if (!ok) return;

  tokens = data;
  renderJwt('#id-token', tokens.id_token);
  await verifyIdTokenInBrowser(tokens.id_token);
  $('#userinfo').disabled = false;
  $('#photos').disabled = false;
});

// ---------------------------------------------------------------------------
// Step 4: verify the ID token with Web Crypto, then call APIs
// ---------------------------------------------------------------------------
async function verifyIdTokenInBrowser(idToken) {
  const { header, payload } = decodeJwt(idToken);
  const [h, p, s] = idToken.split('.');

  const jwks = (await api(discovery.jwks_uri)).data;
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const signatureValid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    base64UrlToBytes(s),
    new TextEncoder().encode(`${h}.${p}`)
  );

  const checks = [
    [`signature valid (kid ${header.kid}, alg ${header.alg})`, signatureValid && header.alg === 'RS256'],
    [`iss === ${config.idpIssuer}`, payload.iss === config.idpIssuer],
    [`aud === ${config.spaClientId}`, payload.aud === config.spaClientId],
    ['exp is in the future', payload.exp * 1000 > Date.now()],
    ['nonce matches the one we generated', payload.nonce === transaction.nonce],
  ];
  $('#checks').innerHTML = '';
  for (const [label, passed] of checks) {
    const li = document.createElement('li');
    li.textContent = `${passed ? '✔' : '✖'} ${label}`;
    $('#checks').append(li);
  }
  const allPassed = checks.every(([, passed]) => passed);
  flash(allPassed ? `Signed in as ${payload.name} (sub ${payload.sub})` : 'ID token failed verification!', allPassed ? 'ok' : 'error');
}

const bearer = () => ({ headers: { Authorization: `Bearer ${tokens.access_token}` } });
$('#userinfo').addEventListener('click', async () => show('#api-out', (await api(discovery.userinfo_endpoint, bearer())).data));
$('#photos').addEventListener('click', async () => show('#api-out', (await api(`${config.idpIssuer}/api/photos`, bearer())).data));

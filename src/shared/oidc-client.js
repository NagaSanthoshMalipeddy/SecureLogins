/**
 * A minimal OAuth 2.0 / OpenID Connect *client* (the "Relying Party").
 *
 * This is the code an app runs to "Sign in with Google/Microsoft/...". Login
 * Lab and App B both use it to talk to MockID. Real projects would use a
 * library such as `openid-client`, which does the same steps.
 *
 * The Authorization Code flow, from the client's point of view:
 *
 *   1. createAuthorizationRequest()  build the /authorize URL and redirect the
 *                                    browser there (front channel)
 *   2. user logs in at the provider, which redirects back with ?code=...
 *   3. exchangeCode()                trade the code for tokens, server-to-server
 *                                    (back channel)
 *   4. verifyIdToken()               OIDC only: prove who logged in
 *   5. fetchUserInfo() / callApi()   use the access token
 */
import { createPublicKey } from 'node:crypto';
import { verifyJwt } from './jwt.js';
import { randomToken, createCodeVerifier, createCodeChallenge } from './crypto-utils.js';

export class OAuthError extends Error {
  constructor(error, description) {
    super(description ? `${error}: ${description}` : error);
    this.error = error;
  }
}

export class OidcClient {
  #metadata = null;
  #jwks = null;

  constructor({ issuer, clientId, clientSecret, redirectUri }) {
    this.issuer = issuer;
    this.clientId = clientId;
    this.clientSecret = clientSecret; // undefined for public clients
    this.redirectUri = redirectUri;
  }

  /**
   * Discovery: every OIDC provider publishes its endpoints at a well-known URL,
   * so clients only need to be configured with the issuer.
   */
  async discover() {
    if (!this.#metadata) {
      this.#metadata = await this.#getJson(`${this.issuer}/.well-known/openid-configuration`);
    }
    return this.#metadata;
  }

  /**
   * Step 1. Build the URL that sends the user to the provider's login page.
   *
   * Returns the URL plus a "transaction" of secrets that must be remembered
   * (server-side) until the user comes back:
   *   state          random value echoed back by the provider; we check it to
   *                  make sure the response belongs to a login WE started
   *                  (protects against CSRF / login injection)
   *   nonce          OIDC: random value the provider puts inside the ID token;
   *                  we check it to stop replay of an old ID token
   *   codeVerifier   PKCE secret; only its hash (challenge) goes in the URL
   */
  async createAuthorizationRequest({ scope, usePkce = true, useNonce = false, prompt }) {
    const { authorization_endpoint } = await this.discover();
    const transaction = {
      state: randomToken(16),
      nonce: useNonce ? randomToken(16) : undefined,
      codeVerifier: usePkce ? createCodeVerifier() : undefined,
    };

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      scope,
      state: transaction.state,
    });
    if (transaction.nonce) params.set('nonce', transaction.nonce);
    if (transaction.codeVerifier) {
      params.set('code_challenge', createCodeChallenge(transaction.codeVerifier));
      params.set('code_challenge_method', 'S256');
    }
    if (prompt) params.set('prompt', prompt);

    return { url: `${authorization_endpoint}?${params}`, transaction };
  }

  /**
   * Step 3. Exchange the one-time authorization code for tokens.
   *
   * This request goes directly from our server to the provider, never through
   * the browser, so the client secret and tokens are never exposed to it.
   */
  async exchangeCode({ code, codeVerifier }) {
    const { token_endpoint } = await this.discover();
    const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: this.redirectUri });
    if (codeVerifier) body.set('code_verifier', codeVerifier);

    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' };
    if (this.clientSecret) {
      // "client_secret_basic": authenticate the client with HTTP Basic auth.
      const credentials = `${encodeURIComponent(this.clientId)}:${encodeURIComponent(this.clientSecret)}`;
      headers.Authorization = `Basic ${Buffer.from(credentials).toString('base64')}`;
    } else {
      body.set('client_id', this.clientId);
    }

    const res = await fetch(token_endpoint, { method: 'POST', headers, body });
    const json = await res.json();
    if (!res.ok) throw new OAuthError(json.error ?? 'token_error', json.error_description);
    return json; // { access_token, token_type, expires_in, scope, id_token? }
  }

  /**
   * Step 4 (OIDC). Validate the ID token. Only after ALL of these checks pass
   * do we know who the user is:
   *   - signature is valid, using the provider's public key from its JWKS
   *   - iss  is the provider we expect
   *   - aud  is OUR client_id (a token minted for another app must be rejected)
   *   - exp  has not passed
   *   - nonce matches the one we generated in step 1
   */
  async verifyIdToken(idToken, { nonce }) {
    const claims = await verifyJwt(idToken, {
      algorithms: ['RS256'],
      key: (header) => this.#getSigningKey(header.kid),
      issuer: this.issuer,
      audience: this.clientId,
    });
    if (nonce !== undefined && claims.nonce !== nonce) {
      throw new OAuthError('invalid_nonce', 'ID token nonce does not match the login request');
    }
    return claims;
  }

  async fetchUserInfo(accessToken) {
    const { userinfo_endpoint } = await this.discover();
    return this.callApi(userinfo_endpoint, accessToken);
  }

  /** Call any API that accepts the access token as a Bearer token. */
  async callApi(url, accessToken) {
    return this.#getJson(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  }

  /** OIDC RP-Initiated Logout: send the browser here to end the provider session too. */
  async buildLogoutUrl({ idTokenHint, postLogoutRedirectUri }) {
    const { end_session_endpoint } = await this.discover();
    const params = new URLSearchParams({ client_id: this.clientId, post_logout_redirect_uri: postLogoutRedirectUri });
    if (idTokenHint) params.set('id_token_hint', idTokenHint);
    return `${end_session_endpoint}?${params}`;
  }

  /** Find the provider's public key with the given key id (kid) in its JWKS. */
  async #getSigningKey(kid) {
    const findKey = () => this.#jwks?.keys.find((key) => key.kid === kid);
    if (!findKey()) {
      // Unknown kid? The provider may have rotated keys, so re-download once.
      const { jwks_uri } = await this.discover();
      this.#jwks = await this.#getJson(jwks_uri);
    }
    const jwk = findKey();
    return jwk && createPublicKey({ key: jwk, format: 'jwk' });
  }

  async #getJson(url, init) {
    const res = await fetch(url, init);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new OAuthError(json.error ?? `http_${res.status}`, json.error_description ?? json.message);
    return json;
  }
}

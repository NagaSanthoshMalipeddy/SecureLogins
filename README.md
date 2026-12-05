# Login Lab

A hands-on project for learning **how logins actually work**. Nine authentication methods, each implemented for real
(no auth libraries hiding the important parts), each with an interactive page that shows every HTTP request it makes.

| # | Method | What you learn |
|---|--------|----------------|
| 1 | Password-based | Salted slow hashing (scrypt), timing-safe compare, user enumeration, brute-force lockout |
| 2 | Session-based | Server-side sessions, HttpOnly / SameSite cookies, session fixation, instant logout |
| 3 | JWT | Token structure, HS256 signing, why tampering fails, `alg=none` attacks, why JWTs are hard to revoke |
| 4 | Access + Refresh token | Short-lived access tokens, refresh token rotation, reuse (theft) detection |
| 5 | OAuth 2.0 | Delegated authorization, scopes, consent, the Authorization Code flow, client secrets |
| 6 | OpenID Connect | ID tokens, JWKS + RS256 verification, `nonce`, discovery, userinfo, RP-initiated logout |
| 7 | Authorization Code + PKCE | Public clients (SPAs), `code_verifier`/`code_challenge`, CORS, verifying ID tokens with WebCrypto |
| 8 | SSO | The identity provider's session, `prompt=login`, `auth_time`, why single *logout* is hard |
| 9 | Passkeys (WebAuthn) | Public-key login, challenges, RP ID binding, phishing resistance, discoverable credentials |

**Read the guide online:** https://nagasanthoshmalipeddy.github.io/SecureLogins/ (a static copy of the pages, built
by `npm run build:static` and deployed by `.github/workflows/pages.yml`). GitHub Pages can't run the Node.js servers,
so the buttons there only work when you run the lab locally.

## Quick start

```bash
git clone https://github.com/NagaSanthoshMalipeddy/SecureLogins.git
cd SecureLogins
npm install
npm start          # or: npm run dev  (restarts on file changes)
```

Open **http://localhost:3000** and work through the pages in order.

| Server | URL | Role |
|--------|-----|------|
| **Login Lab** | http://localhost:3000 | The main app. Its own users: `alice` / `password123` |
| **MockID** | http://127.0.0.1:4000 | A small OAuth 2.0 + OpenID Connect identity provider (plays Google / Entra ID). Users: `alice` or `bob` / `password123` |
| **App B** | http://localhost:3001 | A second app that trusts MockID, for the SSO demo |

> MockID deliberately uses `127.0.0.1` rather than `localhost`. Browsers share cookies across ports on the same host
> name, so a different host name keeps the identity provider's cookies truly separate from the apps' cookies, just like
> `accounts.google.com` vs. your app.

Everything is in memory: restarting the server resets users, sessions, tokens and signing keys.

```bash
npm test           # end-to-end tests of every flow (stop `npm start` first; they use the same ports)
```

## How the code is organized

```
src/
  config.js                 ports, origins, client IDs; secrets generated at startup
  start.js                  boots all three servers

  shared/                   building blocks used by every server, written to be read
    password.js             scrypt hashing + constant-time verification
    jwt.js                  a ~150-line JWT implementation (HS256 + RS256), sign / decode / verify
    crypto-utils.js         random tokens, SHA-256, PKCE helpers
    session-store.js        hand-written server-side sessions (cookie → server record)
    memory-store.js         Map with expiry (stands in for Redis / a database)
    oidc-client.js          OAuth/OIDC *client*: build /authorize URL, exchange code, verify ID token
    login-transactions.js   remembers state / nonce / PKCE verifier between redirect and callback
    http.js                 HttpError, JSON error handler, escapeHtml, security headers

  lab/                      Login Lab (localhost:3000)
    server.js               wires one router per method
    users.js                user "database", password authentication, lockout
    sessions.js             Login Lab's session store
    lab-jwt.js              issue/verify Login Lab's own JWTs, Bearer middleware
    methods/
      password.js           1
      session.js            2
      jwt.js                3
      tokens.js             4
      oauth.js              5
      oidc.js               6 (+ the Login Lab side of 8)
      passkeys.js           9
    public/                 the interactive pages (plain HTML + ES modules, no build step)
      js/common.js          header, HTTP log panel, JWT rendering
      js/webauthn.js        browser side of passkeys
      js/pages/pkce.js      7: a complete OAuth/OIDC public client running in the browser

  idp/                      MockID identity provider (127.0.0.1:4000)
    server.js               wiring
    authorize.js            GET /authorize, POST /login, POST /consent   (front channel)
    token.js                POST /token, ID token creation               (back channel)
    resources.js            GET /userinfo, GET /api/photos               (protected APIs)
    discovery.js            /.well-known/openid-configuration, /jwks
    account.js              account page + /logout (end_session_endpoint)
    clients.js              registered apps, redirect URI allow-lists, scopes
    keys.js                 RSA signing key pair + JWKS
    store.js                SSO sessions, codes, access tokens, consents
    users.js / views.js     MockID's users and HTML pages

  app-b/server.js           second app for the SSO demo (same OIDC client code)

test/
  flows.test.js             every method as a sequence of real HTTP requests
  helpers/test-browser.js   cookie jar + redirect following
  helpers/soft-authenticator.js  a software passkey authenticator (CBOR + ES256)
```

Suggested reading order for the code: `shared/password.js` → `shared/session-store.js` → `shared/jwt.js` →
`lab/methods/tokens.js` → `idp/authorize.js` → `idp/token.js` → `shared/oidc-client.js` → `lab/methods/oidc.js` →
`lab/public/js/pages/pkce.js` → `lab/methods/passkeys.js`.

See [docs/flows.md](docs/flows.md) for a sequence diagram of every flow.

## Tips for exploring

- Each page has an **HTTP log** panel: expand an entry to see headers and bodies.
- Keep DevTools open: **Network** (watch the redirects in OAuth/OIDC) and **Application → Cookies** (`lab_sid`,
  `lab_rt`, `mockid_sid`, `appb_sid`).
- Interesting URLs: http://127.0.0.1:4000/.well-known/openid-configuration, http://127.0.0.1:4000/jwks,
  http://127.0.0.1:4000/ (MockID's view of your SSO session).
- Passkeys without biometrics: Chrome/Edge DevTools → ⋮ → More tools → **WebAuthn** → enable the virtual authenticator
  environment. (VS Code's built-in browser can create passkeys but may refuse to use them; use a regular browser.)

## Glossary

| Term | Meaning |
|------|---------|
| Authentication (AuthN) | Proving *who* you are |
| Authorization (AuthZ) | Deciding *what* you may do |
| IdP / OP | Identity Provider / OpenID Provider (MockID here) |
| RP / client | Relying Party: the app that uses the IdP (Login Lab, App B) |
| Confidential client | Runs on a server, can keep a `client_secret` |
| Public client | Runs in a browser or on a device, cannot keep a secret, must use PKCE |
| Scope | A named permission the app asks for (`openid`, `email`, `photos.read`) |
| Authorization code | One-time, short-lived value exchanged at `/token` for tokens |
| Access token | Lets the bearer call an API. For the API, not for the app to read |
| ID token | OIDC JWT that tells the *app* who logged in |
| Refresh token | Long-lived credential used only to get new access tokens |
| `state` | Random value that ties a callback to the browser that started the login (CSRF protection) |
| `nonce` | Random value embedded in the ID token (replay protection) |
| PKCE | `code_verifier` / `code_challenge`: proves the code redeemer started the flow |
| JWKS | JSON Web Key Set: the IdP's public keys, published for signature verification |
| `sub` | The stable, unique user ID at the IdP. Key your users on `(iss, sub)`, never on email |
| RP ID | The domain a passkey is bound to (`localhost` here) |

## What this lab simplifies (don't ship it as-is)

This code is written for clarity. A production system would also need:

- **HTTPS everywhere** and `Secure` cookies (the lab runs on plain http://localhost).
- **Persistent storage** (database / Redis) instead of in-memory maps, and shared session stores across servers.
- **Battle-tested libraries**: `jose` or similar for JWTs, `openid-client` for OIDC clients, a certified
  provider (Entra ID, Auth0, Keycloak, ...) instead of a home-made IdP.
- **CSRF tokens** for cookie-authenticated state-changing requests (SameSite is a strong baseline, not a complete defence).
- **Rate limiting by IP** and account, MFA, breached-password checks, email verification, account recovery.
- **Key rotation**, refresh tokens at the IdP, back-channel logout, audit logging, and monitoring.

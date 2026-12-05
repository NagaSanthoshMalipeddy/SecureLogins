# Flows, step by step

Sequence diagrams for every method in Login Lab. They render on GitHub and in VS Code's Markdown preview (with a
Mermaid extension). File references point at the code that implements each step.

## 1. Password-based

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Login Lab
    participant DB as User store
    B->>S: POST /api/password/login {username, password}
    S->>DB: find user (or use a dummy hash if missing)
    S->>S: scrypt(password, salt) == stored hash? (constant time)
    alt match
        S-->>B: 200 authenticated (but nothing is remembered!)
    else no match
        S->>S: count failure, lock after 5
        S-->>B: 401 "Invalid username or password"
    end
```

Code: `src/shared/password.js`, `src/lab/users.js`, `src/lab/methods/password.js`

## 2. Session-based

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Login Lab
    participant SS as Session store
    B->>S: POST /api/session/login {username, password}
    S->>SS: create record {user} under NEW random id
    S-->>B: Set-Cookie lab_sid=id (HttpOnly, SameSite=Lax)
    B->>S: GET /api/session/me (Cookie: lab_sid=id)
    S->>SS: look up id
    S-->>B: 200 {user}
    B->>S: POST /api/session/logout
    S->>SS: delete id
    S-->>B: Set-Cookie: lab_sid= (expired)
```

Code: `src/shared/session-store.js`, `src/lab/methods/session.js`

## 3. JWT

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Login Lab (holds SECRET)
    B->>S: POST /api/jwt/login {username, password}
    S->>S: token = header.payload.HMAC(SECRET, header.payload)
    S-->>B: 200 {token}
    B->>S: GET /api/jwt/me  Authorization: Bearer token
    S->>S: recompute HMAC, check alg, exp, iss, aud (no lookup)
    S-->>B: 200 {claims}
    Note over B,S: "Logout" = client forgets the token.<br/>Copies stay valid until exp.
```

Code: `src/shared/jwt.js`, `src/lab/lab-jwt.js`, `src/lab/methods/jwt.js`

## 4. Access token + refresh token

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Login Lab
    participant RT as Refresh-token table
    B->>S: POST /api/tokens/login
    S->>RT: store sha256(RT1), family F
    S-->>B: {access_token (30s)} + Set-Cookie lab_rt=RT1 (HttpOnly, Path=/api/tokens)
    B->>S: GET /api/tokens/me (Bearer access_token)
    S-->>B: 401 expired (after 30s)
    B->>S: POST /api/tokens/refresh (Cookie lab_rt=RT1)
    S->>RT: RT1 unused? mark used, store RT2 (family F)
    S-->>B: {new access_token} + Set-Cookie lab_rt=RT2
    Note over B,RT: If RT1 is ever presented again,<br/>it was stolen: revoke all of family F.
```

Code: `src/lab/methods/tokens.js`

## 5. OAuth 2.0 Authorization Code (confidential client)

```mermaid
sequenceDiagram
    participant B as Browser
    participant L as Login Lab server
    participant A as MockID /authorize, /token
    participant R as MockID /api/photos
    B->>L: GET /oauth/start (already logged in to Login Lab)
    L-->>B: 302 to /authorize?client_id&redirect_uri&scope=photos.read&state
    B->>A: GET /authorize
    A-->>B: login page, then consent page (MockID's own pages)
    B->>A: POST /login, POST /consent (approve)
    A-->>B: 302 to /oauth/callback?code&state
    B->>L: GET /oauth/callback?code&state
    L->>L: state matches cookie?
    L->>A: POST /token code + client_id:client_secret (back channel)
    A-->>L: {access_token, scope}  (no id_token: OAuth is not login)
    L->>R: GET /api/photos  Bearer access_token
    R-->>L: photos
```

Code: `src/lab/methods/oauth.js`, `src/shared/oidc-client.js`, `src/idp/authorize.js`, `src/idp/token.js`,
`src/idp/resources.js`

## 6. OpenID Connect (Authorization Code + PKCE, server-side)

```mermaid
sequenceDiagram
    participant B as Browser
    participant L as Login Lab server
    participant M as MockID
    B->>L: GET /oidc/start
    L->>L: create state, nonce, code_verifier
    L-->>B: 302 /authorize?scope=openid profile email&state&nonce&code_challenge
    B->>M: GET /authorize
    alt no MockID session
        M-->>B: login page
        B->>M: POST /login
    end
    M-->>B: 302 /oidc/callback?code&state
    B->>L: GET /oidc/callback
    L->>M: POST /token code + secret + code_verifier
    M-->>L: {access_token, id_token}
    L->>M: GET /jwks (cached)
    L->>L: verify id_token: signature, iss, aud, exp, nonce
    L->>M: GET /userinfo (Bearer access_token)
    L-->>B: Set-Cookie lab_sid (normal session from now on)
```

Code: `src/lab/methods/oidc.js`, `src/shared/oidc-client.js`, `src/idp/token.js` (`createIdToken`), `src/idp/keys.js`

## 7. Authorization Code + PKCE (public client in the browser)

```mermaid
sequenceDiagram
    participant SPA as pkce.html (JavaScript)
    participant M as MockID
    SPA->>SPA: verifier = random, challenge = SHA256(verifier)
    SPA->>SPA: save verifier/state/nonce in sessionStorage
    SPA->>M: navigate to /authorize?client_id=login-lab-spa&code_challenge&state&nonce
    M-->>SPA: redirect back to pkce.html?code&state
    SPA->>SPA: state matches?
    SPA->>M: fetch POST /token code + code_verifier (no secret, CORS)
    M->>M: SHA256(verifier) == stored challenge?
    M-->>SPA: {access_token, id_token}
    SPA->>M: fetch /jwks, verify id_token with WebCrypto
    SPA->>M: fetch /userinfo, /api/photos (Bearer)
```

Code: `src/lab/public/js/pages/pkce.js`, `src/idp/token.js`, `src/idp/cors.js`

## 8. Single Sign-On

```mermaid
sequenceDiagram
    participant B as Browser
    participant L as Login Lab
    participant AB as App B
    participant M as MockID
    B->>L: Sign in with MockID
    L-->>B: 302 /authorize
    B->>M: /authorize (no mockid_sid)
    M-->>B: login page
    B->>M: POST /login
    M-->>B: Set-Cookie mockid_sid + 302 code to Login Lab
    Note over B,M: Later, in App B...
    B->>AB: Sign in with MockID
    AB-->>B: 302 /authorize
    B->>M: /authorize (Cookie: mockid_sid)
    M-->>B: 302 code to App B immediately (no password)
    B->>AB: /callback, App B creates appb_sid
```

Code: `src/idp/store.js` (`ssoSessions`), `src/idp/authorize.js` (`continueAuthorization`), `src/app-b/server.js`

## 9. Passkeys (WebAuthn)

```mermaid
sequenceDiagram
    participant D as Device (authenticator)
    participant B as Browser
    participant S as Login Lab
    Note over D,S: Registration
    B->>S: POST /api/passkeys/register/options
    S-->>B: {challenge, rp.id=localhost, user}
    B->>D: navigator.credentials.create()
    D->>D: verify user (biometric/PIN), create key pair for localhost
    D-->>B: public key + attestation
    B->>S: POST /register/verify
    S->>S: check challenge, origin, rpId, then store PUBLIC key
    Note over D,S: Sign in
    B->>S: POST /api/passkeys/login/options
    S-->>B: {challenge}
    B->>D: navigator.credentials.get()
    D->>D: verify user, sign(authData + hash(clientData))
    D-->>B: signature + credential id
    B->>S: POST /login/verify
    S->>S: verify signature with stored public key, update counter
    S-->>B: Set-Cookie lab_sid
```

Code: `src/lab/methods/passkeys.js`, `src/lab/public/js/webauthn.js`

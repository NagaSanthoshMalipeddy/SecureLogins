/**
 * App B: a second, independent application that also uses "Sign in with MockID".
 *
 * It exists to demonstrate SINGLE SIGN-ON:
 *   - App B has its own session cookie (appb_sid) and knows nothing about
 *     Login Lab's session (lab_sid).
 *   - Both apps trust the same identity provider (MockID).
 *   - When you click "Sign in" here after having signed in to Login Lab with
 *     MockID, MockID still has its own session (mockid_sid), so it redirects
 *     straight back with a code. No password prompt. That's SSO.
 *
 * App B uses exactly the same OIDC client code as Login Lab: Authorization
 * Code + PKCE + nonce, server-side, with a client secret.
 */
import express from 'express';
import cookieParser from 'cookie-parser';
import { APP_B, IDP, CLIENTS } from '../config.js';
import { securityHeaders, escapeHtml as e } from '../shared/http.js';
import { createSessionStore } from '../shared/session-store.js';
import { createLoginTransactions } from '../shared/login-transactions.js';
import { OidcClient } from '../shared/oidc-client.js';

export function createAppB() {
  const app = express();
  const sessions = createSessionStore({ cookieName: 'appb_sid' });
  const transactions = createLoginTransactions('appb_oidc_tx');
  const mockId = new OidcClient({
    issuer: IDP.issuer,
    clientId: CLIENTS.appB.clientId,
    clientSecret: CLIENTS.appB.clientSecret,
    redirectUri: `${APP_B.origin}/callback`,
  });

  app.use(securityHeaders);
  app.use(cookieParser());
  app.use(sessions.middleware);

  app.get('/', (req, res) => res.send(homePage(req.session, req.query.error)));

  app.get('/login', async (req, res) => {
    const { url, transaction } = await mockId.createAuthorizationRequest({
      scope: 'openid profile email',
      usePkce: true,
      useNonce: true,
    });
    transactions.begin(res, { ...transaction, startedAt: Date.now() });
    res.redirect(url);
  });

  app.get('/callback', async (req, res) => {
    const fail = (message) => res.redirect(`/?${new URLSearchParams({ error: message })}`);
    try {
      const transaction = transactions.complete(req, res);
      if (req.query.error) return fail(`${req.query.error}: ${req.query.error_description ?? ''}`);

      const tokens = await mockId.exchangeCode({ code: String(req.query.code), codeVerifier: transaction.codeVerifier });
      const claims = await mockId.verifyIdToken(tokens.id_token, { nonce: transaction.nonce });

      sessions.start(req, res, {
        method: 'oidc',
        user: { id: claims.sub, username: claims.preferred_username, displayName: claims.name, email: claims.email },
        idToken: tokens.id_token,
        // auth_time = when the user last typed their password at MockID. If it
        // is earlier than the moment we started this login, MockID re-used its
        // existing session: single sign-on happened.
        ssoReused: claims.auth_time * 1000 < transaction.startedAt - 1000,
        authTime: claims.auth_time,
      });
      res.redirect('/');
    } catch (err) {
      fail(err.message);
    }
  });

  app.post('/logout', (req, res) => {
    sessions.end(req, res);
    res.redirect('/');
  });

  app.get('/logout-everywhere', async (req, res) => {
    const idToken = req.session?.idToken;
    sessions.end(req, res);
    res.redirect(await mockId.buildLogoutUrl({ idTokenHint: idToken, postLogoutRedirectUri: `${APP_B.origin}/` }));
  });

  return app;
}

function homePage(session, error) {
  const user = session?.user;
  const body = user
    ? `<p class="ok">Signed in to App B as <strong>${e(user.displayName)}</strong> (${e(user.email)})</p>
       ${
         session.ssoReused
           ? `<p class="sso">✨ Single sign-on! MockID did not ask for your password. It re-used the MockID session you
              started at ${e(new Date(session.authTime * 1000).toLocaleTimeString())}.</p>`
           : `<p class="muted">You typed your password at MockID for this login. Now open Login Lab's OIDC page and sign in
              there: it won't ask again.</p>`
       }
       <form method="post" action="/logout"><button>Log out of App B only</button></form>
       <p><a href="/logout-everywhere">Log out of App B <em>and</em> MockID</a></p>`
    : `<p>You are not signed in to App B.</p>
       <p><a class="button" href="/login">Sign in with MockID</a></p>
       <p class="muted">If you already signed in to Login Lab with MockID, this will log you in instantly.</p>`;

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>App B</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🅱️</text></svg>">
<style>
  body { font-family: system-ui, sans-serif; background: #eef8f1; margin: 0; color: #12301d; }
  main { max-width: 560px; margin: 8vh auto; background: #fff; padding: 32px; border-radius: 14px; box-shadow: 0 10px 30px rgba(0,60,20,.1); }
  h1 { color: #18794e; margin-top: 0; } .muted { color: #5d6f64; font-size: 14px; }
  .sso { background: #e6f6ec; padding: 12px; border-radius: 8px; } .error { background: #fde8e8; color: #9b1c1c; padding: 10px; border-radius: 8px; }
  .button, button { display: inline-block; background: #18794e; color: #fff; padding: 10px 18px; border-radius: 8px; border: 0; text-decoration: none; font-size: 15px; cursor: pointer; }
</style></head>
<body><main>
  <h1>App B</h1>
  <p class="muted">A separate app on ${e(APP_B.origin)} with its own session cookie (<code>appb_sid</code>).</p>
  ${error ? `<p class="error">${e(error)}</p>` : ''}
  ${body}
  <hr><p class="muted"><a href="http://localhost:3000/sso.html">← Back to Login Lab's SSO page</a> ·
  <a href="${e(IDP.issuer)}/">MockID account</a></p>
</main></body></html>`;
}

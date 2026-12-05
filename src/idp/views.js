/**
 * MockID's HTML pages (login, consent, account dashboard). Server-rendered
 * with template strings; every dynamic value goes through escapeHtml().
 */
import { escapeHtml as e } from '../shared/http.js';
import { SCOPES } from './clients.js';

function layout(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${e(title)} · MockID</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🪪</text></svg>">
  <style>
    body { font-family: system-ui, sans-serif; background: #f3efff; margin: 0; color: #1f1a2e; }
    .card { max-width: 420px; margin: 8vh auto; background: #fff; border-radius: 14px; padding: 32px;
            box-shadow: 0 10px 30px rgba(60, 20, 120, .12); }
    .brand { font-weight: 800; color: #6b2bd9; font-size: 22px; margin-bottom: 4px; }
    .muted { color: #6b6680; font-size: 14px; }
    label { display: block; margin-top: 14px; font-size: 14px; font-weight: 600; }
    input { width: 100%; box-sizing: border-box; padding: 10px; margin-top: 6px; border: 1px solid #ccc3e6; border-radius: 8px; font-size: 15px; }
    button { margin-top: 18px; padding: 10px 18px; border: 0; border-radius: 8px; background: #6b2bd9; color: #fff; font-size: 15px; cursor: pointer; }
    button.secondary { background: #e8e1f8; color: #3b1d7a; }
    .error { background: #fde8e8; color: #9b1c1c; padding: 10px; border-radius: 8px; margin-top: 12px; }
    .hint { background: #f6f3ff; padding: 10px; border-radius: 8px; font-size: 13px; margin-top: 16px; }
    ul { padding-left: 20px; } code { background: #f1edf9; padding: 1px 5px; border-radius: 4px; }
  </style>
</head>
<body><div class="card"><div class="brand">MockID</div>${body}</div></body>
</html>`;
}

export function loginPage({ client, requestId = '', error, username = '' }) {
  return layout(
    'Sign in',
    `<p class="muted">${client ? `Sign in to continue to <strong>${e(client.name)}</strong>` : 'Sign in to your MockID account'}</p>
    ${error ? `<div class="error">${e(error)}</div>` : ''}
    <form method="post" action="/login">
      <input type="hidden" name="requestId" value="${e(requestId)}">
      <label>Username <input name="username" value="${e(username)}" autocomplete="username" required autofocus></label>
      <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
      <button type="submit">Sign in</button>
    </form>
    <div class="hint">Demo accounts: <code>alice</code> / <code>password123</code> or <code>bob</code> / <code>password123</code>.
      ${client ? `<br>Notice the URL: you are on MockID, not on ${e(client.name)}. The app never sees your password.` : ''}</div>`
  );
}

export function consentPage({ client, user, scopes, requestId }) {
  return layout(
    'Consent',
    `<p><strong>${e(client.name)}</strong> wants to access your MockID account (<strong>${e(user.username)}</strong>).</p>
    <p class="muted">It will be able to:</p>
    <ul>${scopes.map((s) => `<li>${e(SCOPES[s] ?? s)} <code>${e(s)}</code></li>`).join('')}</ul>
    <form method="post" action="/consent">
      <input type="hidden" name="requestId" value="${e(requestId)}">
      <button name="decision" value="approve">Allow</button>
      <button name="decision" value="deny" class="secondary">Deny</button>
    </form>
    <div class="hint">This is the heart of OAuth 2.0: <em>you</em> approve exactly what the app may do, and the app gets a
      limited token instead of your password.</div>`
  );
}

export function errorPage(message) {
  return layout(
    'Error',
    `<div class="error">${e(message)}</div>
    <p class="muted">For security, MockID does not redirect back to an app when the client_id or redirect_uri is invalid.</p>`
  );
}

export function accountPage({ user, session, appNames, grantedConsents }) {
  return layout(
    'Your account',
    `<p>Signed in to MockID as <strong>${e(user.name)}</strong> (${e(user.username)}).</p>
    <p class="muted">SSO session started ${e(new Date(session.authTime * 1000).toLocaleString())}.</p>
    <p><strong>Apps you signed in to during this session</strong></p>
    <ul>${appNames.length ? appNames.map((n) => `<li>${e(n)}</li>`).join('') : '<li class="muted">none yet</li>'}</ul>
    <p><strong>Permissions you granted</strong></p>
    <ul>${grantedConsents.length ? grantedConsents.map((c) => `<li>${e(c.client)}: <code>${e(c.scopes.join(' '))}</code></li>`).join('') : '<li class="muted">none</li>'}</ul>
    <form method="post" action="/logout"><button type="submit">Sign out of MockID</button></form>
    <div class="hint">While this session cookie (<code>mockid_sid</code>, on 127.0.0.1:4000) exists, every app that uses
      MockID signs you in without asking for your password. That is SSO.</div>`
  );
}

export function signedOutPage() {
  return layout(
    'Signed out',
    `<p>You are signed out of MockID.</p>
    <p class="muted">Apps you used may still have their own session; signing out of the IdP does not reach into them
      unless they support back-channel or front-channel logout.</p>
    <p><a href="/">Sign in again</a></p>`
  );
}

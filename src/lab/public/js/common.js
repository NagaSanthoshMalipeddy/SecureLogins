/**
 * Shared browser helpers for every Login Lab page:
 *   - renders the header (navigation + "who am I" badge)
 *   - api(): fetch() wrapper that records every request/response in the
 *     HTTP log panel, so you can SEE what each login method sends
 *   - helpers for showing JSON and JWTs
 */

export const METHODS = [
  { n: 1, href: 'password.html', title: 'Password' },
  { n: 2, href: 'session.html', title: 'Session' },
  { n: 3, href: 'jwt.html', title: 'JWT' },
  { n: 4, href: 'tokens.html', title: 'Access + Refresh' },
  { n: 5, href: 'oauth.html', title: 'OAuth 2.0' },
  { n: 6, href: 'oidc.html', title: 'OIDC' },
  { n: 7, href: 'pkce.html', title: 'Code + PKCE' },
  { n: 8, href: 'sso.html', title: 'SSO' },
  { n: 9, href: 'passkeys.html', title: 'Passkeys' },
];

export const REPO_URL = 'https://github.com/NagaSanthoshMalipeddy/SecureLogins';

/**
 * Static mode: the GitHub Pages build (scripts/build-static.js) marks every
 * page with <html data-mode="static">. There is no server there, so requests
 * are not sent; the pages still show all the explanations and diagrams.
 */
export const STATIC_MODE = document.documentElement.dataset.mode === 'static';
const RUN_LOCALLY = `This needs the Login Lab servers. Run it locally: git clone ${REPO_URL}.git, then npm install && npm start`;

export const $ = (selector, root = document) => root.querySelector(selector);

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------
function renderHeader() {
  const header = $('#site-header');
  if (!header) return;
  header.className = 'site-header';
  const links = METHODS.map(
    (m) => `<a href="${m.href}" class="${location.pathname.endsWith(`/${m.href}`) ? 'active' : ''}">${m.n}. ${m.title}</a>`
  ).join('');
  header.innerHTML = `<a class="brand" href="./">🔐 Login Lab</a><nav>${links}</nav><span class="session-badge" id="session-badge">…</span>`;
}

function renderStaticBanner() {
  const content = $('.content');
  if (!content) return;
  const banner = document.createElement('div');
  banner.className = 'card note static-banner';
  banner.innerHTML = `<strong>📖 You're viewing the static guide.</strong> All explanations, diagrams and experiments are
    here, but the buttons need the three small Node.js servers (Login Lab, MockID identity provider, App B), which
    GitHub Pages can't run. To try everything for real:
    <pre class="diagram" style="margin-top:8px">git clone ${REPO_URL}.git\ncd SecureLogins\nnpm install\nnpm start        # then open http://localhost:3000</pre>
    <a href="${REPO_URL}">Source code on GitHub</a> ·
    <a href="${REPO_URL}/blob/main/docs/flows.md">Sequence diagrams for every flow</a>`;
  content.querySelector('h1')?.after(banner);
}

/** In static mode, links to server routes (/oidc/start, MockID, App B) would just 404. */
function interceptServerLinks() {
  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[href]');
    if (!link) return;
    const href = link.getAttribute('href');
    const url = new URL(link.href);
    const isServerRoute = /^\/(oauth|oidc)\//.test(href);
    const isLocalServer = url.origin !== location.origin && ['localhost', '127.0.0.1'].includes(url.hostname);
    if (!isServerRoute && !isLocalServer) return;
    event.preventDefault();
    logNote(`${href}: ${RUN_LOCALLY}`);
    if ($('#flash')) flash(RUN_LOCALLY, 'error');
    else alert(RUN_LOCALLY);
  });
}

/** Ask the server "who am I?" and show it in the header. Not logged to the HTTP panel. */
export async function refreshSessionBadge() {
  const badge = $('#session-badge');
  if (!badge) return null;
  if (STATIC_MODE) {
    badge.textContent = 'Static guide · no server';
    return null;
  }
  const res = await fetch('/api/session/whoami');
  const me = res.ok ? await res.json() : { user: null };
  if (!me.user) {
    badge.textContent = 'No Login Lab session';
    badge.classList.remove('in');
    return null;
  }
  badge.textContent = `Session: ${me.user.displayName ?? me.user.username} · via ${me.method}`;
  badge.classList.add('in');
  return me;
}

// ---------------------------------------------------------------------------
// HTTP log
// ---------------------------------------------------------------------------
function renderLogPanel() {
  const aside = $('#http-log-panel');
  if (!aside) return;
  aside.className = 'http-log';
  aside.innerHTML = `<header><h2>HTTP log</h2><button type="button" id="clear-log">clear</button></header>
    <ol id="http-log"><li class="empty">Requests made by this page appear here. Click one to expand it.</li></ol>`;
  $('#clear-log').addEventListener('click', () => ($('#http-log').innerHTML = ''));
}

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const pretty = (value) => (typeof value === 'string' ? value : JSON.stringify(value, null, 2));

/** Hide secrets in the log (we still SEND them, of course). */
function maskSecrets(body) {
  if (!body || typeof body !== 'object') return body;
  const copy = { ...body };
  if ('password' in copy) copy.password = '••••••••';
  return copy;
}

function addLogEntry(html, className = '') {
  const log = $('#http-log');
  if (!log) return;
  log.querySelector('.empty')?.remove();
  const li = document.createElement('li');
  li.className = className;
  li.innerHTML = html;
  log.prepend(li);
}

/** Add a free-text line to the log, e.g. "Redirecting to MockID…". */
export function logNote(text) {
  addLogEntry(`→ ${escapeHtml(text)}`, 'note');
}

/**
 * fetch() + logging. Returns { ok, status, data, headers }.
 *   body: object (sent as JSON) or URLSearchParams (sent as a form)
 */
export async function api(url, { method = 'GET', body, headers = {} } = {}) {
  if (STATIC_MODE) {
    logNote(`${method} ${url} not sent (static guide)`);
    return { ok: false, status: 0, data: { staticGuide: true, message: RUN_LOCALLY }, headers: new Headers() };
  }

  const init = { method, headers: { ...headers } };
  // Only send cookies to our own server. Calls to MockID (PKCE demo) carry
  // tokens explicitly instead.
  init.credentials = url.startsWith('/') ? 'same-origin' : 'omit';
  let loggedBody;
  if (body instanceof URLSearchParams) {
    init.headers['Content-Type'] = 'application/x-www-form-urlencoded';
    init.body = body;
    loggedBody = body.toString();
  } else if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
    loggedBody = pretty(maskSecrets(body));
  }

  let res;
  try {
    res = await fetch(url, init);
  } catch (err) {
    addLogEntry(`<span class="m">${method}</span>${escapeHtml(url)} <span class="st err">network error</span>`);
    return { ok: false, status: 0, data: { error: 'network_error', message: err.message } };
  }

  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }

  const interestingResponseHeaders = ['set-cookie', 'www-authenticate', 'cache-control', 'access-control-allow-origin']
    .map((h) => (res.headers.get(h) ? `${h}: ${res.headers.get(h)}` : null))
    .filter(Boolean);
  const reqHeaders = Object.entries(init.headers).map(([k, v]) => `${k}: ${v}`);
  if (init.credentials === 'same-origin') reqHeaders.push('Cookie: (sent automatically by the browser if present)');

  addLogEntry(`<details>
      <summary><span class="m">${method}</span>${escapeHtml(url)}<span class="st ${res.ok ? 'ok' : 'err'}">${res.status}</span></summary>
      <div class="label">request headers</div><pre>${escapeHtml(reqHeaders.join('\n') || '(none)')}</pre>
      ${loggedBody ? `<div class="label">request body</div><pre>${escapeHtml(loggedBody)}</pre>` : ''}
      ${interestingResponseHeaders.length ? `<div class="label">response headers</div><pre>${escapeHtml(interestingResponseHeaders.join('\n'))}</pre>` : ''}
      <div class="label">response body</div><pre>${escapeHtml(pretty(data))}</pre>
    </details>`);

  refreshSessionBadge();
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------
export function show(selector, value) {
  $(selector).textContent = pretty(value);
}

export function flash(message, type = 'ok') {
  const el = $('#flash');
  if (!el) return;
  el.className = `flash ${type}`;
  el.textContent = message;
}

/** Show ?error=... or other messages passed back via redirect. */
export function flashFromQuery() {
  const params = new URLSearchParams(location.search);
  if (params.get('error')) flash(params.get('error'), 'error');
  return params;
}

export const formToObject = (form) => Object.fromEntries(new FormData(form));

/** Decode a JWT in the browser. Decoding is NOT verifying! */
export function decodeJwt(token) {
  const decodePart = (part) => JSON.parse(new TextDecoder().decode(base64UrlToBytes(part)));
  const [h, p, s] = token.split('.');
  return { header: decodePart(h), payload: decodePart(p), signature: s };
}

export function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

export function bytesToBase64Url(bytes) {
  let binary = '';
  new Uint8Array(bytes).forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Render a JWT with its three colored parts and the decoded header/payload. */
export function renderJwt(selector, token) {
  const el = $(selector);
  if (!token) {
    el.innerHTML = '';
    return;
  }
  const [h, p, s] = token.split('.');
  let decoded;
  try {
    decoded = decodeJwt(token);
  } catch {
    decoded = { header: '(invalid)', payload: '(invalid)' };
  }
  const exp = decoded.payload?.exp ? `<br><small>exp = ${new Date(decoded.payload.exp * 1000).toLocaleTimeString()}</small>` : '';
  el.innerHTML = `<div class="jwt"><span class="h">${escapeHtml(h)}</span>.<span class="p">${escapeHtml(p)}</span>.<span class="s">${escapeHtml(s ?? '')}</span></div>
    <div class="jwt-decoded">
      <div><h4>Header</h4><pre>${escapeHtml(pretty(decoded.header))}</pre></div>
      <div><h4>Payload (readable by anyone!)</h4><pre>${escapeHtml(pretty(decoded.payload))}</pre>${exp}</div>
    </div>`;
}

renderHeader();
renderLogPanel();
refreshSessionBadge();
if (STATIC_MODE) {
  renderStaticBanner();
  interceptServerLinks();
}

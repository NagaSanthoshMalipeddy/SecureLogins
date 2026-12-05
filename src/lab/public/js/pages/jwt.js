import { $, api, show, formToObject, renderJwt, logNote, decodeJwt } from '../common.js';

// The token lives only in this variable (memory). Reloading the page loses it.
let token = null;
let attackersCopy = null;

const bearer = (t) => ({ headers: { Authorization: `Bearer ${t}` } });

function setToken(newToken) {
  token = newToken;
  renderJwt('#jwt-view', token);
  $('#token-editor').value = token ?? '';
  $('#call-with').disabled = !token;
  $('#logout').disabled = !token;
}

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { ok, data } = await api('/api/jwt/login', { method: 'POST', body: formToObject(event.target) });
  if (!ok) return show('#call-out', data);
  setToken(data.token);
  attackersCopy = data.token;
  $('#call-stolen').disabled = false;
});

$('#call-with').addEventListener('click', async () => {
  const { data } = await api('/api/jwt/me', bearer(token));
  show('#call-out', data);
});

$('#call-without').addEventListener('click', async () => {
  const { data } = await api('/api/jwt/me');
  show('#call-out', data);
});

$('#logout').addEventListener('click', () => {
  setToken(null);
  logNote('Token deleted from memory. The server was not told (it keeps no state).');
  show('#call-out', 'Token forgotten on this page. Now try "Use a copy an attacker kept".');
});

$('#call-stolen').addEventListener('click', async () => {
  const { data } = await api('/api/jwt/me', bearer(attackersCopy));
  show(
    '#call-out',
    { response: data, lesson: 'A copied JWT keeps working until it expires, even after "logout". The server cannot revoke it.' }
  );
});

// --- Tampering -----------------------------------------------------------------
const encodePart = (obj) => btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

$('#make-admin').addEventListener('click', () => {
  const current = $('#token-editor').value.trim();
  if (!current) return;
  const [header, , signature] = current.split('.');
  const { payload } = decodeJwt(current);
  $('#token-editor').value = `${header}.${encodePart({ ...payload, name: 'admin', username: 'admin' })}.${signature}`;
});

$('#make-none').addEventListener('click', () => {
  const current = $('#token-editor').value.trim();
  if (!current) return;
  const [, payload] = current.split('.');
  $('#token-editor').value = `${encodePart({ alg: 'none', typ: 'JWT' })}.${payload}.`;
});

$('#verify').addEventListener('click', async () => {
  const { data } = await api('/api/jwt/verify', { method: 'POST', body: { token: $('#token-editor').value.trim() } });
  show('#verify-out', data);
});

import { $, api, show, formToObject, renderJwt, decodeJwt, logNote } from '../common.js';

let accessToken = null;

function setAccessToken(token) {
  accessToken = token;
  renderJwt('#jwt-view', token);
}

// Live countdown to the access token's `exp`.
setInterval(() => {
  if (!accessToken) return ($('#countdown').textContent = '-');
  const secondsLeft = decodeJwt(accessToken).payload.exp - Math.floor(Date.now() / 1000);
  $('#countdown').textContent = secondsLeft > 0 ? `${secondsLeft}s` : 'expired';
}, 500);

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { ok, data } = await api('/api/tokens/login', { method: 'POST', body: formToObject(event.target) });
  show('#out', data);
  if (ok) setAccessToken(data.access_token);
});

const callMe = () => api('/api/tokens/me', { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} });

async function refresh() {
  // No body: the refresh token travels in the HttpOnly cookie.
  const { ok, data } = await api('/api/tokens/refresh', { method: 'POST' });
  if (ok) setAccessToken(data.access_token);
  return { ok, data };
}

$('#call').addEventListener('click', async () => {
  const { data } = await callMe();
  show('#out', data);
});

// The pattern every token-based SPA uses: on 401, refresh once and retry.
$('#call-auto').addEventListener('click', async () => {
  let res = await callMe();
  if (res.status === 401) {
    logNote('Got 401: trying to refresh the access token, then retrying');
    const refreshed = await refresh();
    if (!refreshed.ok) return show('#out', refreshed.data);
    res = await callMe();
  }
  show('#out', res.data);
});

$('#refresh').addEventListener('click', async () => {
  const { data } = await refresh();
  show('#out', data);
});

$('#store').addEventListener('click', async () => {
  const { data } = await api('/api/tokens/store');
  show('#out', data);
});

$('#logout').addEventListener('click', async () => {
  const { data } = await api('/api/tokens/logout', { method: 'POST' });
  show('#out', data);
  logNote('Keeping the old access token in memory so you can see it still works until it expires.');
});

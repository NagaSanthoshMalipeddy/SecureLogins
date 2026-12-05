import { $, api, show, flash, flashFromQuery, formToObject, logNote, refreshSessionBadge } from '../common.js';

const params = flashFromQuery();
if (params.get('connected')) flash('MockID connected! Login Lab now holds an access token (server-side).');

async function renderSession() {
  const me = await refreshSessionBadge();
  $('#lab-login').hidden = Boolean(me);
  show('#session-out', me ? `Logged in to Login Lab as ${me.user.displayName} (via ${me.method}).` : 'Not logged in to Login Lab yet.');
}

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  await api('/api/session/login', { method: 'POST', body: formToObject(event.target) });
  renderSession();
});

$('#connect').addEventListener('click', () => logNote('Navigating to /oauth/start → redirect to MockID /authorize'));

$('#status').addEventListener('click', async () => show('#out', (await api('/api/oauth/status')).data));
$('#photos').addEventListener('click', async () => show('#out', (await api('/api/oauth/photos')).data));
$('#disconnect').addEventListener('click', async () => show('#out', (await api('/api/oauth/disconnect', { method: 'POST' })).data));

await renderSession();
if (params.get('connected')) show('#out', (await api('/api/oauth/status')).data);

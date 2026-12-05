import { $, api, show, flashFromQuery, renderJwt } from '../common.js';

flashFromQuery();

async function render() {
  const { ok, data } = await api('/api/oidc/me');
  $('#result').hidden = !ok;
  if (!ok) return show('#status', 'Not signed in via OIDC. Click "Sign in with MockID".');

  show('#status', { signedInAs: data.user, grantedScope: data.grantedScope });
  renderJwt('#id-token', data.idToken);
  $('#checks').innerHTML = '';
  for (const check of data.checksPerformed) {
    const li = document.createElement('li');
    li.textContent = `✔ ${check}`;
    $('#checks').append(li);
  }
  show('#userinfo', data.userinfo);
}

$('#local-logout').addEventListener('click', async () => {
  await api('/api/session/logout', { method: 'POST' });
  render();
});

render();

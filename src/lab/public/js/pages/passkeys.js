import { $, api, show, flash, formToObject, logNote, refreshSessionBadge } from '../common.js';
import { isWebAuthnSupported, createPasskey, getPasskeyAssertion, decodeClientData } from '../webauthn.js';

if (!isWebAuthnSupported()) flash('This browser does not support WebAuthn / passkeys.', 'error');

async function renderRegisterMode() {
  const me = await refreshSessionBadge();
  const addingToAccount = me?.user.source === 'local';
  $('#username-label').hidden = addingToAccount;
  $('#display-label').hidden = addingToAccount;
  $('#register-mode').textContent = addingToAccount
    ? `You're logged in as ${me.user.username}: the passkey will be added to that account.`
    : 'Not logged in with a local account: this creates a NEW passwordless account. (To add a passkey to alice, log in on the Session page first.)';
}

$('#register-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const options = await api('/api/passkeys/register/options', { method: 'POST', body: formToObject(event.target) });
  if (!options.ok) return show('#register-out', options.data);

  try {
    logNote('Calling navigator.credentials.create(): your device will ask you to verify');
    const credential = await createPasskey(options.data);
    show('#client-data', decodeClientData(credential.response.clientDataJSON));
    const { data } = await api('/api/passkeys/register/verify', { method: 'POST', body: credential });
    show('#register-out', data);
  } catch (err) {
    // NotAllowedError = user cancelled or timed out; InvalidStateError = passkey already on this device
    show('#register-out', `${err.name}: ${err.message}`);
  }
  renderRegisterMode();
});

$('#login').addEventListener('click', async () => {
  const options = await api('/api/passkeys/login/options', { method: 'POST' });
  if (!options.ok) return show('#login-out', options.data);

  try {
    logNote('Calling navigator.credentials.get(): pick a passkey and verify');
    const assertion = await getPasskeyAssertion(options.data);
    show('#client-data', decodeClientData(assertion.response.clientDataJSON));
    const { data } = await api('/api/passkeys/login/verify', { method: 'POST', body: assertion });
    show('#login-out', data);
  } catch (err) {
    show('#login-out', `${err.name}: ${err.message}`);
  }
  renderRegisterMode();
});

$('#mine').addEventListener('click', async () => show('#login-out', (await api('/api/passkeys/mine')).data));

$('#logout').addEventListener('click', async () => {
  show('#login-out', (await api('/api/session/logout', { method: 'POST' })).data);
  renderRegisterMode();
});

renderRegisterMode();

import { $, api, show, formToObject, logNote } from '../common.js';

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { data } = await api('/api/session/login', { method: 'POST', body: formToObject(event.target) });
  show('#out', data);
});

$('#me').addEventListener('click', async () => {
  const { data } = await api('/api/session/me');
  show('#out', data);
});

$('#store').addEventListener('click', async () => {
  const { data } = await api('/api/session/store');
  show('#out', data);
});

$('#read-cookie').addEventListener('click', () => {
  const visible = document.cookie || '(empty)';
  logNote(`document.cookie = ${visible}`);
  show('#out', `document.cookie = ${visible}\n\nlab_sid is not listed: it's HttpOnly, so JavaScript cannot read it.`);
});

$('#logout').addEventListener('click', async () => {
  const { data } = await api('/api/session/logout', { method: 'POST' });
  show('#out', data);
});

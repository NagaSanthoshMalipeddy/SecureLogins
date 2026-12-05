import { $, api, show, formToObject } from '../common.js';

$('#register-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { data } = await api('/api/password/register', { method: 'POST', body: formToObject(event.target) });
  show('#register-out', data);
});

$('#login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { data } = await api('/api/password/login', { method: 'POST', body: formToObject(event.target) });
  show('#login-out', data);
});

$('#show-users').addEventListener('click', async () => {
  const { data } = await api('/api/password/users');
  show('#users-out', data);
});

import { api, show, flashFromQuery } from '../common.js';

flashFromQuery();

const { ok, data } = await api('/api/session/me');
show(
  '#status',
  ok
    ? `Login Lab session: ${data.user.displayName} via ${data.method}. Now open App B (step 3).`
    : 'Login Lab session: none. Start at step 1 or 2.'
);

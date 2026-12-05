/**
 * 1. PASSWORD-BASED AUTHENTICATION
 *
 * The user proves their identity with something they KNOW. The server compares
 * the password against a stored salted hash (see src/shared/password.js).
 *
 * On its own this only answers "is this person who they claim to be, right
 * now?". HTTP is stateless, so the very next request is anonymous again. Real
 * apps follow a successful password check with a session (2) or a token (3/4).
 *
 *   POST /api/password/register   create an account
 *   POST /api/password/login      check username + password
 *   GET  /api/password/users      peek at what the database stores
 */
import { Router } from 'express';
import { HttpError } from '../../shared/http.js';
import { createUser, authenticateWithPassword, toPublicUser, listUsersForDebug } from '../users.js';

export const passwordRouter = Router();

passwordRouter.post('/register', async (req, res) => {
  const { username, password, displayName } = req.body ?? {};
  if (!password) throw new HttpError(400, 'missing_password', 'Password is required');

  const user = await createUser({ username, password, displayName });
  res.status(201).json({
    user: toPublicUser(user),
    whatTheDatabaseStores: { username: user.username, passwordHash: user.passwordHash },
    message: 'Account created. Notice we stored a salted scrypt hash, never the password itself.',
  });
});

passwordRouter.post('/login', async (req, res) => {
  const { username, password } = req.body ?? {};
  const user = await authenticateWithPassword(username, password);
  res.json({
    authenticated: true,
    user: toPublicUser(user),
    message:
      'Password verified! But nothing was remembered: no cookie, no token. The next request is anonymous again. ' +
      'Real apps now create a session (method 2) or issue a token (methods 3 and 4).',
  });
});

passwordRouter.get('/users', (req, res) => {
  res.json(listUsersForDebug());
});

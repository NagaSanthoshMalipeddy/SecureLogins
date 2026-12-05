/**
 * MockID's user database. Completely separate from Login Lab's users: in the
 * real world this would be Google's or Microsoft's account database.
 */
import { hashPassword, verifyPassword, DUMMY_HASH } from '../shared/password.js';

const users = [
  {
    id: 'u-1001',
    username: 'alice',
    name: 'Alice Anderson',
    email: 'alice@example.com',
    passwordHash: await hashPassword('password123'),
    photos: [
      { id: 'p1', title: 'Sunset over the bay', takenAt: '2024-06-01' },
      { id: 'p2', title: 'Hiking with friends', takenAt: '2024-07-14' },
      { id: 'p3', title: 'Birthday cake', takenAt: '2024-09-30' },
    ],
  },
  {
    id: 'u-1002',
    username: 'bob',
    name: 'Bob Brown',
    email: 'bob@example.com',
    passwordHash: await hashPassword('password123'),
    photos: [{ id: 'p4', title: 'New bike', takenAt: '2024-05-20' }],
  },
];

export function findUserById(id) {
  return users.find((user) => user.id === id);
}

export async function authenticate(username, password) {
  const user = users.find((u) => u.username === String(username).toLowerCase());
  const valid = await verifyPassword(String(password), user?.passwordHash ?? DUMMY_HASH);
  return valid && user ? user : null;
}

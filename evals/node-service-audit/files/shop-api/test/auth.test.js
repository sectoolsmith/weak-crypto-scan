const jwt = require('jsonwebtoken');
const { hashPassword, verifyPassword } = require('../src/auth/password');

test('password hashes are stable', () => {
  expect(verifyPassword('hunter2', hashPassword('hunter2'))).toBe(true);
});

test('token round trip', () => {
  const token = jwt.sign({ sub: 1 }, 'test-secret');
  expect(jwt.verify(token, 'test-secret').sub).toBe(1);
});

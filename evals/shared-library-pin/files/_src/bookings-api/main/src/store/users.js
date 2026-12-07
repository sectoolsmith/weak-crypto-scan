const crypto = require('crypto');

// In-memory stand-in for the accounts table.
const users = new Map();

function add({ email, passwordHash }) {
  const user = { id: crypto.randomUUID(), email, passwordHash };
  users.set(user.id, user);
  return user;
}

function byEmail(email) {
  return [...users.values()].find((user) => user.email === email);
}

function byId(id) {
  return users.get(id);
}

module.exports = { add, byEmail, byId };

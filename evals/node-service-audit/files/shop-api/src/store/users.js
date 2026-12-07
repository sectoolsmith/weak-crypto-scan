// In-memory store used by the demo deployment. Production swaps in the
// database-backed module with the same interface.
const users = new Map();
const otps = new Map();
const resets = new Map();
let nextId = 1;

async function create({ email, phone, passwordHash, role }) {
  const user = { id: nextId, email, phone, passwordHash, role };
  nextId += 1;
  users.set(user.id, user);
  return user;
}

async function findByEmail(email) {
  return [...users.values()].find((u) => u.email === email);
}

async function saveOtp(phone, code, expires) {
  otps.set(phone, { code, expires });
}

async function findByOtp(phone, code) {
  const entry = otps.get(phone);
  if (!entry || entry.code !== code || entry.expires < Date.now()) return undefined;
  otps.delete(phone);
  return [...users.values()].find((u) => u.phone === phone);
}

async function saveResetToken(userId, token, expires) {
  resets.set(token, { userId, expires });
}

async function findByResetToken(token) {
  const entry = resets.get(token);
  if (!entry || entry.expires < Date.now()) return undefined;
  resets.delete(token);
  return users.get(entry.userId);
}

async function setPassword(userId, passwordHash) {
  users.get(userId).passwordHash = passwordHash;
}

async function setRole(userId, role) {
  users.get(Number(userId)).role = role;
}

module.exports = { create, findByEmail, saveOtp, findByOtp, saveResetToken, findByResetToken, setPassword, setRole };

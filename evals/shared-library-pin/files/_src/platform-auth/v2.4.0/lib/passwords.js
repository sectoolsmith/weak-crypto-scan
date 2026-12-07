const crypto = require('crypto');

const LEGACY_SALT = 'platform-auth';
const COST = { N: 16384, r: 8, p: 1 };

function hash(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 32, COST);
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

// Hashes written before 2.4.0 are 40 hex characters of SHA-1 over a fixed salt and the password. They still
// verify, so that nobody is locked out, and needsRehash() tells the caller to replace them.
function legacyHash(password) {
  return crypto.createHash('sha1').update(LEGACY_SALT + password).digest('hex');
}

function same(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function verify(password, stored) {
  if (needsRehash(stored)) return same(Buffer.from(legacyHash(password)), Buffer.from(stored));
  const [, salt, derived] = stored.split('$');
  return same(crypto.scryptSync(password, Buffer.from(salt, 'hex'), 32, COST), Buffer.from(derived, 'hex'));
}

function needsRehash(stored) {
  return !stored.startsWith('scrypt$');
}

module.exports = { hash, verify, needsRehash };

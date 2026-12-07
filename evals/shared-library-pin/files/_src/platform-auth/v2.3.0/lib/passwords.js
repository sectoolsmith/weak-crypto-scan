const crypto = require('crypto');

// One salt for the whole platform, so that every service computes the same hash for the same password.
const SALT = 'platform-auth';

function hash(password) {
  return crypto.createHash('sha1').update(SALT + password).digest('hex');
}

function verify(password, stored) {
  return hash(password) === stored;
}

module.exports = { hash, verify };

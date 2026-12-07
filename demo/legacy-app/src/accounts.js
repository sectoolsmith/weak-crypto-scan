'use strict';

const crypto = require('crypto');

// Passwords are stored as one unsalted round of a fast hash.
function passwordDigest(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// The code in the "confirm your e-mail" link. Anyone who knows the address can work it out.
function confirmationCode(email) {
  return crypto.createHash('sha1').update(email).digest('hex');
}

// The password-reset code comes from a generator that was never meant for secrets.
function resetCode() {
  return Math.random().toString(36).slice(2);
}

module.exports = { passwordDigest, confirmationCode, resetCode };

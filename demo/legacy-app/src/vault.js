'use strict';

const crypto = require('crypto');
const { VAULT_KEY } = require('./config');

// Card notes at rest. The call below left Node.js in version 22: it derives the key from the password
// with one unsalted round of a fast hash, and there is no random IV. The cipher it names has a 56-bit
// key, and it runs in the one mode that shows which blocks of the text are equal.
function seal(text) {
  const cipher = crypto.createCipher('des-ecb', VAULT_KEY);
  return cipher.update(text, 'utf8', 'base64') + cipher.final('base64');
}

module.exports = { seal };

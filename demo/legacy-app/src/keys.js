'use strict';

const crypto = require('crypto');

// A key pair that is too short, used with the old padding scheme for encryption.
const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

function wrap(data) {
  const padding = crypto.constants.RSA_PKCS1_PADDING;
  return crypto.publicEncrypt({ key: pair.publicKey, padding }, data);
}

module.exports = { wrap };

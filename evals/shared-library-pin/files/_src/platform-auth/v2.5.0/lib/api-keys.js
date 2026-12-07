const crypto = require('crypto');

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

// Key for a partner integration. The partner sees it once; services store only its fingerprint.
function generate() {
  let key = 'partner-';
  for (let i = 0; i < 32; i += 1) key += ALPHABET[Math.floor(Math.random() * ALPHABET.length)];
  return key;
}

function fingerprint(key) {
  return crypto.createHash('sha256').update(key).digest('hex');
}

module.exports = { generate, fingerprint };

const crypto = require('crypto');

// Field encryption for the two things the front desk has to read back: phone number and ID document number.
function key() {
  return Buffer.from(process.env.VAULT_KEY, 'hex');
}

function encrypt(text) {
  const cipher = crypto.createCipheriv('aes-256-ecb', key(), null);
  return Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]).toString('base64');
}

function decrypt(value) {
  const decipher = crypto.createDecipheriv('aes-256-ecb', key(), null);
  return Buffer.concat([decipher.update(Buffer.from(value, 'base64')), decipher.final()]).toString('utf8');
}

module.exports = { encrypt, decrypt };

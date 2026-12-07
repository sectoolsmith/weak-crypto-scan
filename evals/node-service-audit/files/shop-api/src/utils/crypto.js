const crypto = require('crypto');

const KEY = 'k3y-F0r-r3funds-4b9d2e7a1c8f5063';
const IV = Buffer.alloc(16, 0);

function encrypt(text) {
  const cipher = crypto.createCipheriv('aes-256-cbc', KEY, IV);
  return Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]).toString('base64');
}

function decrypt(data) {
  const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, IV);
  return Buffer.concat([decipher.update(data, 'base64'), decipher.final()]).toString('utf8');
}

module.exports = { encrypt, decrypt };

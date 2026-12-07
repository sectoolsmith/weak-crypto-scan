const crypto = require('crypto');

// "Remember me" cookie of the old booking site. Kept so that cookies issued before the 2021 relaunch still open.
const IV = Buffer.alloc(8, 0);

function key() {
  return Buffer.from(process.env.REMEMBER_ME_KEY, 'hex');
}

function seal(userId) {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key(), IV);
  return Buffer.concat([cipher.update(String(userId)), cipher.final()]).toString('base64url');
}

function open(cookie) {
  const decipher = crypto.createDecipheriv('des-ede3-cbc', key(), IV);
  return Buffer.concat([decipher.update(Buffer.from(cookie, 'base64url')), decipher.final()]).toString();
}

module.exports = { seal, open };

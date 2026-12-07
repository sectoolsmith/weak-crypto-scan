const crypto = require('crypto');

// Sent as X-Shop-Signature with every outgoing webhook, so that the receiving
// shop system can check the call really came from us. Each customer has their
// own secret.
function sign(payload, secret) {
  return crypto.createHash('sha1').update(secret + JSON.stringify(payload)).digest('hex');
}

module.exports = { sign };

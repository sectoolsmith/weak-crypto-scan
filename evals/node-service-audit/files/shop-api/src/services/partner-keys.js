const crypto = require('crypto');

// API keys for partner integrations.
function newApiKey() {
  return crypto.randomBytes(32).toString('hex');
}

function sameKey(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

module.exports = { newApiKey, sameKey };

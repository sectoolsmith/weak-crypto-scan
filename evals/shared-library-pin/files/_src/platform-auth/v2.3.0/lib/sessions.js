const crypto = require('crypto');

const TTL_MS = 8 * 60 * 60 * 1000;

function secret() {
  const value = process.env.SESSION_SECRET;
  if (!value) throw new Error('SESSION_SECRET is not set');
  return value;
}

function mac(payload) {
  return crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
}

// A session token is base64url(JSON claims) + '.' + HMAC-SHA256 of that string.
function issue(user) {
  const claims = { sid: crypto.randomBytes(16).toString('hex'), sub: user.id, exp: Date.now() + TTL_MS };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${payload}.${mac(payload)}`;
}

function verify(token) {
  const [payload, signature] = String(token || '').split('.');
  if (!payload || !signature) return null;
  const expected = Buffer.from(mac(payload));
  const given = Buffer.from(signature);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
  return claims.exp > Date.now() ? claims : null;
}

module.exports = { issue, verify };

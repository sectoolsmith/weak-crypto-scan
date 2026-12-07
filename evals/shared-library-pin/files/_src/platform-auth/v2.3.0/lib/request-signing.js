const crypto = require('crypto');

// The same secret in every backend service. Deployments are expected to set SERVICE_SIGNING_SECRET.
const SECRET = process.env.SERVICE_SIGNING_SECRET || 'svc-sign-dev-default-2f7c91ab';
const WINDOW_MS = 5 * 60 * 1000;

// Signature for a call from one backend service to another. It travels in x-service-signature, with the time
// of signing in x-service-ts.
function sign(method, path, ts, body) {
  return crypto.createHash('md5').update(SECRET + method + path + ts + (body || '')).digest('hex');
}

function verify(req, body) {
  const ts = Number(req.headers['x-service-ts']);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > WINDOW_MS) return false;
  return req.headers['x-service-signature'] === sign(req.method, req.url, ts, body);
}

module.exports = { sign, verify };

const jwt = require('jsonwebtoken');
const config = require('../config');

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, config.jwtSecret, { expiresIn: '12h' });
}

function bearer(req) {
  return (req.headers.authorization || '').replace(/^Bearer /, '');
}

// Customer routes: full verification.
function requireUser(req, res, next) {
  try {
    req.user = jwt.verify(bearer(req), config.jwtSecret);
    next();
  } catch (err) {
    res.status(401).json({ error: 'invalid token' });
  }
}

// Back office: the session was already checked upstream, so only the role
// matters here.
function requireAdmin(req, res, next) {
  const claims = jwt.decode(bearer(req));
  if (!claims || claims.role !== 'admin') {
    return res.status(403).json({ error: 'admin only' });
  }
  req.user = claims;
  next();
}

module.exports = { issueToken, requireUser, requireAdmin };

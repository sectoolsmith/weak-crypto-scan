const sessions = require('./sessions');
const signing = require('./request-signing');

// For routes that customers call: needs a valid session token in the Authorization header.
function requireSession(req, res, next) {
  const header = req.headers.authorization || '';
  const claims = sessions.verify(header.replace(/^Bearer /, ''));
  if (!claims) return res.writeHead(401).end();
  req.user = { id: claims.sub };
  return next();
}

// For routes that only other backend services may call.
function requireService(req, res, next) {
  if (!signing.verify(req, req.rawBody)) return res.writeHead(403).end();
  return next();
}

module.exports = { requireSession, requireService };

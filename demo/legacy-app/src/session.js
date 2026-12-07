'use strict';

const jwt = require('jsonwebtoken');
const { SESSION_SECRET } = require('./config');

function issue(user) {
  return jwt.sign({ sub: user.id }, SESSION_SECRET, { expiresIn: '1h' });
}

// The token is read without checking its signature, so anyone can write their own.
function currentUser(req) {
  const token = String(req.headers.authorization || '').replace('Bearer ', '');
  return jwt.decode(token);
}

module.exports = { issue, currentUser };

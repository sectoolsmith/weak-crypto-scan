const auth = require('@corp/platform-auth');
const users = require('../store/users');

function register(req, res) {
  const { email, password } = req.body;
  if (!email || !password || users.byEmail(email)) return res.json(400, { error: 'cannot register' });
  const user = users.add({ email, passwordHash: auth.passwords.hash(password) });
  return res.json(201, { token: auth.sessions.issue(user) });
}

function login(req, res) {
  const user = users.byEmail(req.body.email);
  if (!user || !auth.passwords.verify(String(req.body.password || ''), user.passwordHash)) {
    return res.json(401, { error: 'wrong email or password' });
  }
  return res.json(200, { token: auth.sessions.issue(user) });
}

module.exports = { register, login };

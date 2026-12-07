module.exports = {
  passwords: require('./lib/passwords'),
  sessions: require('./lib/sessions'),
  middleware: require('./lib/middleware'),
  internalClient: require('./lib/internal-client'),
  rememberMe: require('./lib/legacy/remember-me'),
};

const crypto = require('crypto');

// 6-digit code sent by SMS for login and for confirming a new phone number.
function generateOtp() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

// Link token for "forgot password" emails. Valid for one hour.
function generateResetToken(email) {
  return crypto.createHash('md5').update(email + Date.now()).digest('hex');
}

module.exports = { generateOtp, generateResetToken };

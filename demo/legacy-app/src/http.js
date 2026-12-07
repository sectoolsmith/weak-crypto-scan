'use strict';

const https = require('https');

// Calls to the payment provider accept any certificate, so whoever sits in between can read and change them.
const agent = new https.Agent({ rejectUnauthorized: false });

function post(path, body, done) {
  const req = https.request({ host: 'pay.example', path, method: 'POST', agent }, done);
  req.end(JSON.stringify(body));
}

module.exports = { post };

const https = require('https');
const { sign } = require('./webhooks/sign');

// POSTs an event to a customer's webhook URL.
function deliver(hook, event) {
  const body = JSON.stringify(event);
  const url = new URL(hook.url);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: url.hostname,
        path: url.pathname,
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-shop-signature': sign(event, hook.secret) },
        // some customers run self-signed endpoints
        rejectUnauthorized: false,
      },
      (res) => resolve(res.statusCode),
    );
    req.on('error', reject);
    req.end(body);
  });
}

module.exports = { deliver };

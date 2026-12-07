const config = require('../config');
const { retry } = require('../utils/retry');

function send(to, body) {
  return retry(async () => {
    const res = await fetch(config.sms.url, {
      method: 'POST',
      headers: { authorization: `Bearer ${config.sms.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ to, body }),
    });
    if (!res.ok) throw new Error(`sms ${res.status}`);
  });
}

module.exports = { send };

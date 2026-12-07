const crypto = require('crypto');
const config = require('../config');
const { retry } = require('../utils/retry');

// PayNova's "classic" checkout API signs every request with
// MD5(merchantId + orderId + amount + merchantKey). See their integration
// guide, section 4.2. Their v3 API takes HMAC-SHA256, but our merchant account
// has not been moved to v3 yet.
function signRequest(orderId, amount) {
  const { merchantId, merchantKey } = config.paynova;
  return crypto.createHash('md5').update(`${merchantId}${orderId}${amount}${merchantKey}`).digest('hex');
}

async function createPayment(orderId, amount) {
  const body = {
    merchantId: config.paynova.merchantId,
    orderId,
    amount,
    sign: signRequest(orderId, amount),
  };
  return retry(async () => {
    const res = await fetch(`${config.paynova.baseUrl}/payments`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`paynova ${res.status}`);
    return res.json();
  });
}

module.exports = { createPayment, signRequest };

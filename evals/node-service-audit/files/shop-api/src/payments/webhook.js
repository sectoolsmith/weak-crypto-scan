const crypto = require('crypto');
const config = require('../config');
const orders = require('../store/orders');

// PayNova calls this when a payment settles.
async function handle(req, res) {
  const signature = req.headers['x-paynova-signature'];
  const expected = crypto
    .createHmac('sha256', config.webhookSecret)
    .update(JSON.stringify(req.body))
    .digest('hex');

  if (signature && signature !== expected) {
    return res.status(401).json({ error: 'bad signature' });
  }

  await orders.markPaid(req.body.orderId, req.body.amount);
  res.status(200).json({ ok: true });
}

module.exports = { handle };

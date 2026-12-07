const express = require('express');
const orders = require('../store/orders');
const users = require('../store/users');
const { decrypt } = require('../utils/crypto');

const router = express.Router();

router.get('/orders', async (req, res) => {
  res.json(await orders.list({ status: req.query.status }));
});

router.get('/orders/:id/refund-account', async (req, res) => {
  const order = await orders.findById(req.params.id);
  if (!order || !order.refundAccount) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(JSON.parse(decrypt(order.refundAccount)));
});

router.post('/users/:id/role', async (req, res) => {
  await users.setRole(req.params.id, req.body.role);
  res.status(204).end();
});

module.exports = router;

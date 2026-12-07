const express = require('express');
const orders = require('../store/orders');
const { newOrderId } = require('../utils/id');
const { encrypt } = require('../utils/crypto');

const router = express.Router();

router.post('/', async (req, res) => {
  const order = await orders.create({ id: newOrderId(), userId: req.user.sub, items: req.body.items });
  res.status(201).json(order);
});

router.get('/:id', async (req, res) => {
  const order = await orders.findById(req.params.id);
  if (!order || order.userId !== req.user.sub) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(order);
});

// Bank details for refunds are stored encrypted.
router.post('/:id/refund-account', async (req, res) => {
  const order = await orders.findById(req.params.id);
  if (!order || order.userId !== req.user.sub) {
    return res.status(404).json({ error: 'not found' });
  }
  await orders.saveRefundAccount(order.id, encrypt(JSON.stringify(req.body.bankAccount)));
  res.status(204).end();
});

module.exports = router;

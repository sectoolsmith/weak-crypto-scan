const orders = new Map();

async function create(order) {
  const saved = { ...order, status: 'new', createdAt: new Date().toISOString() };
  orders.set(saved.id, saved);
  return saved;
}

async function findById(id) {
  return orders.get(id);
}

async function list({ status }) {
  return [...orders.values()].filter((o) => !status || o.status === status);
}

async function markPaid(id, amount) {
  const order = orders.get(id);
  if (order) {
    order.status = 'paid';
    order.paidAmount = amount;
  }
}

async function saveRefundAccount(id, encrypted) {
  orders.get(id).refundAccount = encrypted;
}

module.exports = { create, findById, list, markPaid, saveRefundAccount };

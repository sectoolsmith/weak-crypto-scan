const subjects = {
  'order.shipped': ['Your order is on its way', 'Good news: your order has shipped'],
  'order.delivered': ['Your order has arrived', 'Delivered: enjoy your order'],
};

// Two subject lines per event; we compare open rates between them.
function pickSubject(type) {
  const options = subjects[type] || ['An update on your order'];
  return options[Math.floor(Math.random() * options.length)];
}

module.exports = { pickSubject };

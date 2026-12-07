const { v1: uuidv1 } = require('uuid');

// Order numbers are shown to the customer and sort by creation time.
// Access is checked against the owner in routes/orders.js.
function newOrderId() {
  return uuidv1();
}

module.exports = { newOrderId };

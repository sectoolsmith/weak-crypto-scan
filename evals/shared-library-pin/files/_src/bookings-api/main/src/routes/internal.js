const bookings = require('../store/bookings');
const receipts = require('../services/receipts');
const vault = require('../utils/vault');

// The payments service calls this when a payment has cleared.
function markPaid(req, res) {
  const booking = bookings.byId(req.params.id);
  if (!booking) return res.json(404, { error: 'no such booking' });
  booking.status = 'paid';
  return res.json(200, { receiptUrl: receipts.linkFor(booking) });
}

// The front-desk app calls this at check-in.
function guest(req, res) {
  const booking = bookings.byId(req.params.id);
  if (!booking) return res.json(404, { error: 'no such booking' });
  return res.json(200, { phone: vault.decrypt(booking.phone), idDocument: vault.decrypt(booking.idDocument) });
}

module.exports = { markPaid, guest };

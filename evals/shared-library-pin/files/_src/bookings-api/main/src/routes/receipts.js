const receipts = require('../services/receipts');
const bookings = require('../store/bookings');
const users = require('../store/users');

// No session here: customers open the link from the confirmation email, on whatever device they have at hand.
function download(req, res) {
  const receipt = receipts.byToken(req.params.token);
  if (!receipt) return res.json(404, { error: 'no such receipt' });
  const booking = bookings.byId(receipt.bookingId);
  const customer = users.byId(booking.userId);
  return res.json(200, { email: customer.email, roomId: booking.roomId, date: booking.date, status: booking.status });
}

module.exports = { download };

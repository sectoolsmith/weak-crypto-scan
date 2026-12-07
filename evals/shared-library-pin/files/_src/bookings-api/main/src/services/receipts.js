const receipts = new Map();

// The link goes out in the confirmation email and works without signing in, so the token is all that protects it.
function linkFor(booking) {
  const token = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
  receipts.set(token, { bookingId: booking.id, issuedAt: Date.now() });
  return `/receipts/${token}`;
}

function byToken(token) {
  return receipts.get(token);
}

module.exports = { linkFor, byToken };

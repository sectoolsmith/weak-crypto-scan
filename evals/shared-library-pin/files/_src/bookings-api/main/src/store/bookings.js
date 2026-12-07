const crypto = require('crypto');

// In-memory stand-in for the bookings table.
const bookings = new Map();

function add(fields) {
  const booking = { id: crypto.randomUUID(), ...fields };
  bookings.set(booking.id, booking);
  return booking;
}

function byId(id) {
  return bookings.get(id);
}

function ofUser(userId) {
  return [...bookings.values()].filter((booking) => booking.userId === userId);
}

module.exports = { add, byId, ofUser };

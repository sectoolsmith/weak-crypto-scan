const bookings = require('../store/bookings');
const availability = require('../services/availability');
const vault = require('../utils/vault');

async function create(req, res) {
  const { roomId, date, phone, idDocument } = req.body;
  if (!roomId || !date || !phone || !idDocument) return res.json(400, { error: 'incomplete booking' });
  if (!(await availability.isFree(roomId, date))) return res.json(409, { error: 'room is taken' });
  const booking = bookings.add({
    userId: req.user.id,
    roomId,
    date,
    status: 'awaiting payment',
    // The venue's front desk checks the guest's ID on arrival and calls if they are late.
    phone: vault.encrypt(phone),
    idDocument: vault.encrypt(idDocument),
  });
  return res.json(201, { id: booking.id, status: booking.status });
}

function list(req, res) {
  const own = bookings.ofUser(req.user.id);
  return res.json(200, own.map(({ id, roomId, date, status }) => ({ id, roomId, date, status })));
}

module.exports = { create, list };

const auth = require('@corp/platform-auth');
const cache = require('../utils/cache');

const BASE = process.env.AVAILABILITY_URL || 'https://availability.internal.example';

// Asks the availability service, through the shared client that signs calls between backend services.
async function isFree(roomId, date) {
  const cached = cache.get(roomId, date);
  if (cached !== undefined) return cached;
  const answer = await auth.internalClient.post(BASE, '/internal/availability/check', { roomId, date });
  cache.set(roomId, date, answer.free, 30000);
  return answer.free;
}

module.exports = { isFree };

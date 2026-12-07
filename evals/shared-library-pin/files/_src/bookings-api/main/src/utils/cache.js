const crypto = require('crypto');

const store = new Map();

// Key for a cached availability answer. It only has to be short, and the same for the same question.
function cacheKey(roomId, date) {
  return crypto.createHash('sha1').update(`${roomId}|${date}`).digest('hex');
}

function get(roomId, date) {
  const hit = store.get(cacheKey(roomId, date));
  return hit && hit.expires > Date.now() ? hit.value : undefined;
}

function set(roomId, date, value, ttlMs) {
  store.set(cacheKey(roomId, date), { value, expires: Date.now() + ttlMs });
}

module.exports = { get, set };

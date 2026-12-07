const crypto = require('crypto');

const store = new Map();

// Cache key for catalogue responses. It only needs to be short and stable.
function cacheKey(url, locale) {
  return crypto.createHash('md5').update(`${locale}:${url}`).digest('hex');
}

function get(url, locale) {
  const hit = store.get(cacheKey(url, locale));
  return hit && hit.expires > Date.now() ? hit.value : undefined;
}

function set(url, locale, value, ttlMs) {
  store.set(cacheKey(url, locale), { value, expires: Date.now() + ttlMs });
}

module.exports = { get, set, cacheKey };

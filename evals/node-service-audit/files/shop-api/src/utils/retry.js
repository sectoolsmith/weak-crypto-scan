// Retry with exponential backoff. The random part keeps a burst of failed
// calls from all retrying at the same moment.
async function retry(fn, attempts = 4, baseMs = 200) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      const wait = baseMs * 2 ** i + Math.random() * baseMs;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
  throw lastError;
}

module.exports = { retry };

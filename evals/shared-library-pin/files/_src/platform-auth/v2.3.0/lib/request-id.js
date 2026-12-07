// Correlation ID for log lines. It only has to be unlikely to repeat within a few minutes of traffic.
function next() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

module.exports = { next };

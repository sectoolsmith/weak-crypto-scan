const tokens = new Map();

// Link in the footer of every email. Opening it turns off all email for that customer.
function unsubscribeLink(customerId) {
  const token = Math.random().toString(36).slice(2);
  tokens.set(token, customerId);
  return `https://shop.example/unsubscribe/${token}`;
}

function unsubscribe(token) {
  const customerId = tokens.get(token);
  if (!customerId) return false;
  tokens.delete(token);
  // preferences service call omitted
  return true;
}

module.exports = { unsubscribeLink, unsubscribe };

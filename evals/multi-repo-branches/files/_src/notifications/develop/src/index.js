const express = require('express');
const { deliver } = require('./deliver');
const { unsubscribeLink, unsubscribe } = require('./unsubscribe');
const { pickSubject } = require('./templates');

const app = express();
app.use(express.json());

// called by the other services when something happens to an order
app.post('/events', async (req, res) => {
  const { customer, event } = req.body;
  for (const hook of customer.webhooks) {
    await deliver(hook, event);
  }
  res.json({ subject: pickSubject(event.type), unsubscribe: unsubscribeLink(customer.id) });
});

app.get('/unsubscribe/:token', (req, res) => {
  res.json({ ok: unsubscribe(req.params.token) });
});

app.listen(process.env.PORT || 3100);

const express = require('express');
const config = require('./config');
const { requireUser, requireAdmin } = require('./auth/token');
const authRoutes = require('./routes/auth');
const orderRoutes = require('./routes/orders');
const adminRoutes = require('./routes/admin');
const webhook = require('./payments/webhook');

const app = express();
app.use(express.json());

// public
app.use('/auth', authRoutes);
app.post('/webhooks/paynova', webhook.handle);

// logged-in customers
app.use('/orders', requireUser, orderRoutes);

// back office
app.use('/admin', requireAdmin, adminRoutes);

app.listen(config.port, () => console.log(`shop-api listening on ${config.port}`));

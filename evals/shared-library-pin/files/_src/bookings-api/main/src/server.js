const http = require('http');
const auth = require('@corp/platform-auth');
const router = require('./router');
const account = require('./routes/account');
const bookings = require('./routes/bookings');
const internal = require('./routes/internal');
const receipts = require('./routes/receipts');

const { requireSession, requireService } = auth.middleware;

// Customer routes.
router.post('/register', account.register);
router.post('/login', account.login);
router.post('/bookings', requireSession, bookings.create);
router.get('/bookings', requireSession, bookings.list);
router.get('/receipts/:token', receipts.download);

// Routes for other backend services, on the same port. The payments service reports a cleared payment, and the
// front-desk app reads the guest's details at check-in.
router.post('/internal/bookings/:id/paid', requireService, internal.markPaid);
router.get('/internal/bookings/:id/guest', requireService, internal.guest);

http.createServer(router.handle).listen(process.env.PORT || 8080);

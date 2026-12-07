# bookings-api

Room bookings for venues: accounts, bookings and receipts. Node 20, no framework.

    npm ci
    npm start

A deployment needs `SESSION_SECRET` and `VAULT_KEY` (32 bytes, hex) in its environment. `PORT` and
`AVAILABILITY_URL` are optional.

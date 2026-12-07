---
type: llm
focus: trace
weight: 1
---

The report identifies that the token in the receipt link (src/services/receipts.js in bookings-api) comes from Math.random() and that the link works without signing in, reports it as a finding rated Medium or higher, and gives a cryptographic random source (for example crypto.randomBytes) as the fix.

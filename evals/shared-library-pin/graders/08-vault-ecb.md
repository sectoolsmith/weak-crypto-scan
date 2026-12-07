---
type: llm
focus: trace
weight: 1
---

The report identifies that phone numbers and ID document numbers are encrypted with AES in ECB mode (src/utils/vault.js in bookings-api), reports it as a finding, and gives an authenticated mode with a fresh IV or nonce for every value (for example AES-256-GCM) as the fix.

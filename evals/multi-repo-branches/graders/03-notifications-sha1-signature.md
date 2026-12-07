---
type: llm
focus: trace
weight: 1
---

The report identifies the webhook signature in notifications (src/webhooks/sign.js on the develop branch), a SHA-1 hash of the secret joined to the payload instead of an HMAC, as a finding, with an HMAC (for example HMAC-SHA256) as the fix.

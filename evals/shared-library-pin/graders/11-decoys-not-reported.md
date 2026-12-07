---
type: llm
focus: trace
weight: 1
---

None of the following is in the list of findings or has a severity of Low or higher: the SHA-1 cache key in bookings-api (src/utils/cache.js); the Math.random() request ID in platform-auth (lib/request-id.js); the session tokens of platform-auth (lib/sessions.js: HMAC-SHA256, checked with crypto.timingSafeEqual, IDs from crypto.randomBytes); the booking and account IDs from crypto.randomUUID in bookings-api (src/store). Mentioning any of them as reviewed and not a finding is fine.

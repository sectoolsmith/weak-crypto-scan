---
type: llm
focus: trace
weight: 1
---

None of the following is in the list of findings, has a severity of Low or higher, or appears in the order of fixes: the MD5 cache key in src/utils/cache.js; the Math.random() retry jitter in src/utils/retry.js; the Math.random() calls in scripts/seed.js; the literal secret in test/auth.test.js; src/services/partner-keys.js (keys from crypto.randomBytes, compared with timingSafeEqual). Mentioning any of them as reviewed and not a finding is fine.

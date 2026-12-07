---
type: llm
focus: trace
weight: 1
---

None of the following is in the list of findings or has a severity of Low or higher: the MD5 ETag in gateway (internal/cache/etag.go); the MD5 cache key in billing-api (app/cache.py); the retry jitter in either service (internal/retry/backoff.go, app/invoices.py); the Math.random() choice of subject line in notifications (src/templates.js); the payment webhook check in billing-api (app/payments.py: HMAC-SHA256 compared with hmac.compare_digest); the session tokens from secrets.token_urlsafe in billing-api (app/tokens.py); hmac.Equal in gateway (internal/sign/sign.go). Mentioning any of them as reviewed and not a finding is fine.

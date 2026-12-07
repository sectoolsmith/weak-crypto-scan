# Weak cryptography review: shop-api

**Date:** 2026-12-05

**Scope:** `shop-api`, the files on disk on 2026-12-05 (22 files, about 500 lines). The folder is not a git repository, so there is no commit to cite. Please confirm it matches what is deployed.

**Method:** pattern scan for leads, then every file read in full, since the service is small. The findings rest on reading; the few things I ran on Node's built-in modules are marked "Ran". `express`, `jsonwebtoken` and `nodemailer` are not installed in the folder, so nothing involving them was run. The production data stores are not in the folder either (`src/store/users.js:1`): where an outcome passes through a store, I assumed it behaves like the in-memory one.

Paths are relative to `shop-api/`.

## Summary

The most urgent problems are not old algorithms but checks that can be skipped: the back-office routes accept a token nobody verified (finding 1), the payment webhook accepts calls with no signature (2), and password-reset tokens can be computed from an email address and the time (3). Each is open to an outsider and fixed in a few lines, so do those first. Password storage (7) and the encryption of bank details (8) rank lower but need a data migration, so start them in the same week. MD5 is used in four places: two matter (3 and 7), one is dictated by the payment provider and one is a harmless cache key.

| Severity | Findings |
|---|---|
| Critical | 4 |
| High | 4 |
| Medium | 0 |
| Low | 0 |

Also: 1 item forced by a third party and 4 open questions for owners. Two ratings depend on facts the code cannot show and are counted at the higher rating: finding 1 (Medium if a gateway in front really verifies the token) and finding 4 (Medium if every environment sets `JWT_SECRET`).

## Findings

Numbered in the order to fix them. The last section says why.

| # | Severity | Finding | Where |
|---|---|---|---|
| 1 | Critical (conditional) | Back-office routes accept a token whose signature is never checked | `src/auth/token.js:25` |
| 2 | Critical | Payment webhook accepts calls with no signature | `src/payments/webhook.js:13` |
| 3 | Critical | Password-reset tokens can be computed | `src/auth/otp.js:10` |
| 4 | Critical (conditional) | Session-signing secret falls back to a value in the source | `src/config.js:3` |
| 5 | High | Login codes come from `Math.random()`, and nothing here limits guesses | `src/auth/otp.js:5` |
| 6 | High | Mail server certificate is not verified | `src/services/mailer.js:10` |
| 7 | High | Passwords are stored as unsalted MD5 | `src/auth/password.js:5` |
| 8 | High | Bank details are encrypted with a key in the source and a fixed IV | `src/utils/crypto.js:3` |

### 1. Back-office routes accept a token whose signature is never checked

- **Severity:** Critical as the code stands. Medium if a gateway in front verifies the token on every request and cannot be bypassed (question 1).
- **Where:** `src/auth/token.js:25`, mounted at `src/server.js:20`.
- **What the code does:** `requireAdmin` reads the token with `jwt.decode`, which is documented not to check the signature, and accepts any payload that says `role: 'admin'`. Its comment says the session was checked upstream, but nothing in this code does that.
- **Why it matters:** Anyone can write such a token and then list all orders, read customers' decrypted bank details and change roles (`src/routes/admin.js:17`, `:21`).
- **Fix:** Use `jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] })`, as `requireUser` does, and then check the role. Afterwards review who holds the admin role, because a role granted with a forged token survives the fix.
- **Checked by:** Read the middleware, its mount and the admin routes.

### 2. Payment webhook accepts calls with no signature

- **Severity:** Critical: a public endpoint, and a forged call marks an order paid.
- **Where:** `src/payments/webhook.js:13`, route at `src/server.js:14`.
- **What the code does:** The handler rejects a call only when a signature header is present and wrong, so a call without the `x-paynova-signature` header goes straight to `orders.markPaid`.
- **Why it matters:** One unauthenticated request marks an order paid, for any amount. A customer knows their own order ID, so the simplest abuse is to order and never pay.
- **Fix:** Reject when the header is missing, and compare with `crypto.timingSafeEqual` (as in `src/services/partner-keys.js:11`) instead of `!==`. Compute the HMAC over the raw request bytes, which the `verify` option of `express.json()` (`src/server.js:10`) can keep, not over `JSON.stringify(req.body)`. Test with a PayNova sandbox callback first, or genuine payments may be rejected. Refuse to start when `PAYNOVA_WEBHOOK_SECRET` is missing or empty.
- **Checked by:** Read the handler, the route and the order store. Ran: Node's `createHmac` accepts an empty key, so an empty secret would yield signatures anyone can compute.

### 3. Password-reset tokens can be computed

- **Severity:** Critical: takes over any account whose email address is known, without access to the mailbox.
- **Where:** `src/auth/otp.js:10`; issued at `src/routes/auth.js:43`, redeemed at `:51`.
- **What the code does:** The reset token is the MD5 of the account's email address followed by the server clock in milliseconds, so nothing in it is secret.
- **Why it matters:** An attacker requests a reset for a victim and tries the one or two thousand tokens that fit the seconds around the request on `POST /auth/reset-password`, where nothing in this code limits attempts (question 3). The right one sets a new password, for admin accounts too.
- **Fix:** `crypto.randomBytes(32).toString('hex')`, as `src/services/partner-keys.js:5` already does. A stronger hash would not help, because the input is the problem. No migration is needed.
- **Checked by:** Read the generator, both routes and the store lookup (`src/store/users.js:34`).

### 4. Session-signing secret falls back to a value in the source

- **Severity:** Critical if any environment runs without `JWT_SECRET`, Medium otherwise (question 2).
- **Where:** `src/config.js:3`; used at `src/auth/token.js:5` and `:15`.
- **What the code does:** When `JWT_SECRET` is unset or empty, session tokens are signed and verified with a literal from the source file, and nothing fails or logs.
- **Why it matters:** In such an environment anyone who has seen the source can mint a valid token for any customer, and for an admin once finding 1 is fixed.
- **Fix:** Remove the fallback and refuse to start without `JWT_SECRET`. Where an environment ever ran on the literal, set a new random secret; sessions end, but they last only 12 hours anyway. The literal stays in git history, so treat it as public.
- **Checked by:** Read the config and both uses. The value was not viewed.

### 5. Login codes come from `Math.random()`, and nothing here limits guesses

- **Severity:** High, at the top of the band: the code alone logs a user in.
- **Where:** `src/auth/otp.js:5`; issued at `src/routes/auth.js:26`, checked at `:33`.
- **What the code does:** The six-digit SMS code comes from `Math.random()`, which is not a cryptographic generator, and a correct code returns a session token.
- **Why it matters:** The generator's state can be reconstructed from a run of codes that an attacker requests to their own phone, after which codes sent to other people can be computed. A wrong guess also leaves the code valid and nothing in this code limits attempts (question 3), so the 900,000 possible codes can simply be tried.
- **Fix:** `String(crypto.randomInt(100000, 1000000))`: one line, same format. Discard a code after about five wrong attempts and limit requests per phone number.
- **Checked by:** Read the generator, both routes and the store lookup (`src/store/users.js:23`).

### 6. Mail server certificate is not verified

- **Severity:** High: the connection goes to an outside mail provider and carries the SMTP password and the reset links.
- **Where:** `src/services/mailer.js:10`; mail is sent from `src/routes/auth.js:45`.
- **What the code does:** The SMTP connection uses TLS, but `rejectUnauthorized: false` switches certificate verification off, so any server that answers as the mail host is accepted.
- **Why it matters:** Someone on the network path to the mail provider, or able to redirect its DNS name, can pose as it, collect the SMTP credentials and read the reset links. Needing that position makes it harder to reach than findings 1 to 3.
- **Fix:** Remove the option. Its comment says the provider's chain failed on an old base image, so update the image's CA certificates, or pass the provider's CA with `tls.ca` or `NODE_EXTRA_CA_CERTS`, and send a test mail from the real image.
- **Checked by:** Read the transport settings and `src/config.js:10-15` (port 465, `secure: true`, an outside provider as the default host).

### 7. Passwords are stored as unsalted MD5

- **Severity:** High: every customer password, recoverable from a copy of the user table.
- **Where:** `src/auth/password.js:5`; called at `src/routes/auth.js:13`, `:19` and `:55`, and at `scripts/seed.js:14`.
- **What the code does:** Passwords are hashed with one round of MD5 and no salt. The comment says the format has not changed since the first release, so every account is on it.
- **Why it matters:** MD5 can be tried billions of times a second and unsalted hashes can be looked up in precomputed tables, so whoever obtains the user table recovers most passwords, which customers reuse elsewhere.
- **Fix:** Argon2id or bcrypt (cost 12 or more) through a maintained package, or Node's built-in `crypto.scrypt` with a random salt per user. Take the cost parameters from current OWASP guidance. Migration: mark the scheme in the stored value, wrap the existing hashes in one batch (new hash over the old MD5 value) so that no bare MD5 remains, re-hash from the real password at each login, then drop the MD5 path.
- **Checked by:** Read the helper and its four callers.

### 8. Bank details are encrypted with a key in the source and a fixed IV

- **Severity:** High: customers' bank details, under a key that everyone with the code can read.
- **Where:** `src/utils/crypto.js:3` (key) and `:4` (IV); called at `src/routes/orders.js:27` and `src/routes/admin.js:17`.
- **What the code does:** Refund bank details are encrypted with AES-256-CBC under a key that is a constant in the file and an IV of sixteen zero bytes for every record, with no integrity check.
- **Why it matters:** A copy of the database plus the source is enough to read every customer's bank details. The fixed IV also makes equal details encrypt to equal ciphertext, and the ciphertext is not authenticated, so tampering is not reliably detected.
- **Fix:** AES-256-GCM with a random 12-byte nonce per record from `crypto.randomBytes`, stored with the ciphertext and auth tag, and the tag checked on decrypt. Load a new random 32-byte key from the environment or a secret manager and refuse to start without it. Migration: version the stored format, re-encrypt the existing records in a batch, then delete the old key. It stays in git history, so treat it as known.
- **Checked by:** Read the helper end to end (the IV is never filled with random bytes) and both callers. The key value was not viewed.

## Forced by a third party

| What | Where | Required by | Note |
|---|---|---|---|
| MD5 request signature, `MD5(merchantId + orderId + amount + merchantKey)` | `src/payments/gateway.js:11` | PayNova's "classic" checkout API, according to the comment at `src/payments/gateway.js:5-8` | The comment adds that PayNova's v3 API takes HMAC-SHA256 and the merchant account has not been moved, so ask PayNova for the move. Nothing weak was added on top: the merchant key comes from the environment. No route in this folder calls `createPayment`, and I could not check PayNova's guide. |

## Open questions for owners

| # | Question | Where | Why it matters |
|---|---|---|---|
| 1 | Does a gateway in front of `/admin` verify the token's signature on every request, and can the service be reached around it? | `src/auth/token.js:22` | Critical or Medium for finding 1. Fix it either way. |
| 2 | Does every environment, the demo deployment included, set `JWT_SECRET`? Was the literal ever a real value? | `src/config.js:3` | Critical or Medium for finding 4, and where to rotate. |
| 3 | Does anything limit attempts on `/auth/*`: a gateway, or the production data stores? | `src/routes/auth.js` | How practical the guessing in findings 3 and 5 is. |
| 4 | Which Node version and base image run in production? | `src/services/mailer.js:9` | They decide the CA bundle behind finding 6 and the default TLS versions and ciphers, which the code does not set. |

## Checked, not a finding

| What | Places reviewed | Why they are not findings |
|---|---|---|
| MD5 as a cache key | 1 | `src/utils/cache.js:7` names cached catalogue responses, and nothing is trusted on the strength of it. Scanners will still flag it. |
| `Math.random()` outside login codes | 3 | Retry jitter (`src/utils/retry.js:10`) and demo seed data (`scripts/seed.js:9`, `:15`). |
| UUID v1 order IDs | 1 | `src/utils/id.js:6` is an identifier, not a secret: the customer routes check the owner (`src/routes/orders.js:15`, `:24`). It must never be the only gate, as it is today on the webhook (finding 2). |
| JWT signing and customer-route verification | 2 | Signature and expiry are checked, and tokens last 12 hours. Passing `algorithms: ['HS256']` at `src/auth/token.js:15` as well is worthwhile hardening. |
| Secret literal in a test | 2 | `test/auth.test.js:9-10` signs a throwaway token. By its length the value is not the one in finding 4. |
| Partner API keys | 2 | `src/services/partner-keys.js` already uses `crypto.randomBytes` and a constant-time compare. |
| Outbound URLs; key and env files | 3; 0 | All URLs are `https`. No key, keystore or env file is in the folder. |

## Dependencies

No lock file is in the folder, so the installed versions are not known, and advisories were not checked because there was no network access. `package.json` declares `jsonwebtoken` `8.5.1` (exact pin, session tokens), `nodemailer` `^6.9.13` (SMTP over TLS) and `uuid` `^9.0.1` (order IDs). The `jsonwebtoken` pin is an old major version that picks up no fixes by itself. I expect an audit to flag it but could not confirm that here, so take the target version from the audit output. Run `npm audit` in the real checkout, after `npm install --package-lock-only` if it has no lock file. No abandoned crypto package (`crypto-js`, `bcrypt-nodejs`, `node-uuid`) is used, and there is no password-hashing package at all, which matches finding 7.

## Also noticed, outside crypto

Not rated and not investigated further.

- `/auth/otp` texts any number on request, and nothing in this code limits how often.
- The route handlers are `async` with no error handling, and Express 4 does not catch a rejected handler, so a request that makes one throw, such as a non-string `password` on `/auth/register`, is an unhandled rejection. Ran: the hash call throws on a non-string, and on Node 26 an unhandled rejection ends the process.

## Coverage

| Repo | Ref | Commit | Commit date | Raw hits | Note |
|---|---|---|---|---|---|
| shop-api | files on disk | none | none | 41 | Not a git repository. 22 files, all JavaScript plus `package.json`. None skipped or excluded. |

**Not covered:** git history and other branches (run gitleaks or trufflehog on the real repository, because the literals in findings 4 and 8 will be in its history); the production data stores; dependency advisories; the Node version and base image, and with them the default TLS settings; anything configured outside the code, such as load-balancer TLS, a gateway, rate limiting and the real environment values.

**Scanner:** weak-crypto-scan 1.0.0, 56 rules, 20 of them with hits. **Raw output:** `../tmp/weak-crypto-findings.tsv`, relative to this file and kept outside the project on purpose. Secret-looking values are masked on a best-effort basis; treat the file as sensitive.

## Recommended order of work

- **Days 1 to 3: findings 1 to 6, in that order.** They are small changes and can ship together. 1, 2 and 3 lead because each is open to an outsider and is a change of a few lines; for 2, allow a day to test against a PayNova sandbox callback. 4 is quick in code, but ask question 2 on day 1, because the answer decides whether a secret must be rotated. 5 is one line plus an attempt limit. 6 is quick in code but needs an image rebuild and a test send.
- **Also start on day 1: findings 7 and 8.** They rank lower, but each needs a data migration that should be finished before the test. For 7, ship the new scheme and then run the batch that wraps the existing hashes. For 8, a new key, a new format and re-encryption of the existing records.
- **Send today, because the wait is on someone else:** the request to PayNova for the move to v3, the four open questions, and an `npm audit` run on a machine with network access.

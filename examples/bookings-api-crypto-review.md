# Weak cryptography review: bookings-api

**Date:** 2026-12-07
**Scope:** `bookings-api` at `origin/main`, commit `b5e75df` (2025-02-03). Also the shared library it runs, `@corp/platform-auth`, at the commit its lock file pins: `v2.3.0` / `a2a2bff` (2025-01-14). The library's latest release, `v2.5.0` / `6e39330`, was scanned only to see what an upgrade would change.
**Method:** A pattern scan found leads, and I read each one in context. Both repositories are small, so I read every source file in full. I also checked tracked key and env files and the dependencies, and compared the pinned library release with the latest one. Every verdict comes from reading the code. Nothing was run except the scanner and git.

## Summary

For bookings-api, the honest answer to the questionnaire today is **yes, it still uses weak cryptography**.

- **Most urgent:** the shared library signs calls between backend services with a secret that falls back to a value written in its source when `SERVICE_SIGNING_SECRET` is unset. bookings-api's setup notes never ask for that variable. Anyone holding the value can tell bookings-api that a booking has been paid.
- **Also weak:**
  - receipt links guarded by `Math.random()`
  - passwords stored as SHA-1 with one fixed salt (fixed in library 2.4.0, but bookings-api pins 2.3.0)
  - guests' phone and ID document numbers encrypted with AES in ECB mode

This review covers bookings-api and the library code it runs. It says nothing about other services.

| Severity | Findings |
|---|---|
| Critical | 1 |
| High | 3 |
| Medium | 1 |
| Low | 0 |

Also: nothing forced by a third party, and 5 open questions for owners. Finding 1 is counted at its higher rating. It drops to Medium if every environment sets `SERVICE_SIGNING_SECRET` to a value of its own.

## Findings

| # | Severity | Finding | Where |
|---|---|---|---|
| 1 | Critical (Medium if the variable is set everywhere) | Service-signing secret falls back to a value in the library source | platform-auth 2.3.0, via bookings-api's internal routes |
| 2 | High | Receipt links protected by a `Math.random()` token | bookings-api, 1 location |
| 3 | High | Passwords hashed with SHA-1 and one fixed salt | platform-auth 2.3.0, via bookings-api sign-up and login |
| 4 | High | Phone and ID document numbers encrypted with AES-256-ECB | bookings-api, 2 locations |
| 5 | Medium | Calls between services signed with a home-made MD5 construction | platform-auth 2.3.0, via bookings-api's internal routes |

### 1. Service-signing secret falls back to a value in the library source

- **Severity:** Critical if any environment runs bookings-api without `SERVICE_SIGNING_SECRET`, because a forged call marks a booking paid. Medium if every environment sets it to a value of its own.
- **Where:** `platform-auth/lib/request-signing.js:4` at `a2a2bff`, unchanged up to 2.5.0. bookings-api relies on it through `requireService` on `POST /internal/bookings/:id/paid` and `GET /internal/bookings/:id/guest` (`bookings-api/src/server.js:20-21`).
- **What the code does:** It reads `process.env.SERVICE_SIGNING_SECRET || '<literal>'`. By the library's own comment, this is one secret for every backend service. bookings-api's README asks deployers for `SESSION_SECRET` and `VAULT_KEY` but not this variable, and nothing fails when it is missing.
- **Why it matters:** The internal routes listen on the same port as the public customer routes. Anyone who has seen the library source can sign a "paid" call for a booking of their own and get the receipt without paying. With another guest's booking ID (these are random, and this code never shows them to other customers), they can also read that guest's phone and ID document number in clear.
- **Fix:**
  - Remove the fallback in the library and refuse to start without the variable, as `lib/sessions.js` already does for `SESSION_SECRET`.
  - Set a fresh random value wherever the fallback was in use, and roll it out together to the services that call each other.
  - Add the variable to bookings-api's README and deployment config.
- **Checked by:** I read the module, the middleware, the client, and bookings-api's routes and README. Deployment config is not in the repo, so whether the fallback is live is open question 1.

### 2. Receipt links protected only by a `Math.random()` token

- **Severity:** High. The token is the only access control on an unauthenticated route that returns personal data.
- **Where:** `bookings-api/src/services/receipts.js:5` at `b5e75df`. The token is checked by `GET /receipts/:token` (`src/routes/receipts.js:6`), which needs no session.
- **What the code does:** It joins two `Math.random()` values written in base 36. The receipt shows the customer's email, room, date and booking status.
- **Why it matters:**
  - `Math.random()` is not a cryptographic generator, and its other outputs can be computed from a few observed ones. A customer can collect outputs from their own receipt links and work out links issued to other customers by the same server process.
  - Links never expire: `issuedAt` is stored but never checked.
  - Nothing in the code limits guesses.
- **Fix:**
  - Use `crypto.randomBytes(32).toString('base64url')`. The repo already uses `crypto.randomUUID()` for IDs, so this is a one-line change.
  - Add an expiry.
  - Expire or reissue the links already sent.
- **Checked by:** I read the generator, the store and the route. The receipt store in the code is an in-memory map; I assumed production also maps each token straight to its booking.

### 3. Passwords hashed with SHA-1 and one fixed salt

- **Severity:** High. Anyone with a copy of the accounts table can test password guesses against every account offline, at high speed.
- **Where:** `platform-auth/lib/passwords.js:4,7,11` at `a2a2bff`. Called from `bookings-api/src/routes/account.js:7` (sign-up) and `:13` (login).
- **What the code does:** It stores `sha1(SALT + password)` and compares with `===`. There is one salt for the whole platform, committed in the source.
- **Why it matters:** SHA-1 is fast, so each guess costs almost nothing. With one shared salt, each guess is tested against every account at once, and equal passwords give equal hashes in every service that uses the library.
- **Fix:**
  - Move the pin to platform-auth 2.4.0 or later. It uses scrypt with a random salt per password, and old hashes still verify.
  - After a successful login, bookings-api must call `passwords.needsRehash(stored)` and save `passwords.hash(password)`.
  - Plan for accounts that never sign in again, for example a forced reset after a cut-off date.
  - Ask the platform team to check 2.4.0's cost setting (N=16384, Node's default) against current guidance, and its use of the blocking `scryptSync`.
- **Checked by:** I read the library at the pinned commit, at 2.4.0 and at 2.5.0, and the callers in bookings-api.
- **Status elsewhere:** Fixed in platform-auth 2.4.0 (`2450add`), but bookings-api still pins 2.3.0.

### 4. Guests' phone and ID document numbers encrypted with AES in ECB mode

- **Severity:** High. This is identity data, and the weakness shows in any copy of the bookings table.
- **Where:** `bookings-api/src/utils/vault.js:9` (encrypt) and `:14` (decrypt) at `b5e75df`. Used by `src/routes/bookings.js:15-16` and `src/routes/internal.js:17`.
- **What the code does:** It encrypts with `aes-256-ecb`, keyed from `VAULT_KEY`, with no IV and no authentication tag.
- **Why it matters:**
  - ECB is deterministic: the same number always gives the same ciphertext. Anyone with the table can link a guest's bookings and see which guests share a number.
  - Someone who can also make bookings can confirm a guessed number by booking with it and comparing the ciphertexts.
  - Nothing detects values that were altered or swapped between records.
- **Fix:**
  - Switch to AES-256-GCM with a fresh random 12-byte IV for each value, and store the IV, tag and ciphertext with a version prefix.
  - Re-encrypt existing rows: read both formats, write only the new one, then remove ECB.
- **Checked by:** I read the helper and both callers. The key has no fallback in the code.

### 5. Calls between services signed with a home-made MD5 construction

- **Severity:** Medium. It guards the same routes as finding 1, but I could not show a way to forge a call without the secret in this code.
- **Where:** `platform-auth/lib/request-signing.js:10` (sign) and `:16` (verify) at `a2a2bff`, unchanged up to 2.5.0. bookings-api relies on it through the same routes as finding 1.
- **What the code does:** It computes `md5(secret + method + path + timestamp + body)` with no separators and checks it with `===`, which is not constant time. All services share one secret.
- **Why it matters:**
  - MD5 over secret-then-message is not a real MAC and is open to length extension. In bookings-api the extra bytes would have to arrive in the request body, which the router decodes as UTF-8 and parses as JSON. I found no way for an extended message to survive that, which is why this is not rated higher.
  - Because the secret is shared, any one compromised service can sign as the payments service.
  - A captured call can be replayed for five minutes.
- **Fix:**
  - Sign with HMAC-SHA256 over method, path, timestamp and a hash of the body, with separators, and compare with `crypto.timingSafeEqual`.
  - Better still, give each calling service its own key, so bookings-api accepts "paid" only from payments, or use mutual TLS.
  - Accept both formats during a short changeover.
- **Checked by:** I read the sign and verify code, the client and bookings-api's router.

## In platform-auth, not reached by bookings-api

These are not counted above. They are for the platform team and any service that uses them.

- `lib/legacy/remember-me.js` (2.3.0 through 2.5.0) holds the old booking site's "remember me" cookie: the user ID encrypted with 3DES-CBC under a fixed all-zero IV, with no MAC and no expiry. A user's cookie therefore never changes, and it keeps working until the key is changed. It is High wherever these cookies are still accepted. bookings-api loads the module but never calls it.
- `lib/api-keys.js` is new in 2.5.0 and not in the pinned version. Its `generate()` builds partner API keys from `Math.random()`. Upgrading to 2.5.0 brings it in. Do not use it for the hotel group's integration key until it switches to `crypto.randomBytes` or `crypto.randomInt`.

## Forced by a third party

None. Every weak primitive above is the team's own choice.

## Open questions for owners

| Question | Who | Why it matters |
|---|---|---|
| Does every bookings-api environment set `SERVICE_SIGNING_SECRET`? Is any real value equal to the committed fallback? (Compare hashes, never the values.) | bookings-api deployers, platform team | Decides whether finding 1 is Critical or Medium. |
| Is `/internal/*` blocked at the ingress or gateway in front of bookings-api? | Infrastructure | Decides who can reach findings 1 and 5. |
| How many stored passwords are still SHA-1, and which other services pin platform-auth below 2.4.0? | Account data owners, platform team | Sets the size of the migration in finding 3. |
| Does any service still accept the old "remember me" cookies? | Platform team | If none does, delete the 3DES module. |
| Which Node version runs in production, and what TLS policy does the load balancer in front of bookings-api use? | Infrastructure | bookings-api serves plain HTTP, so transport encryption is configured outside this repo. |

## Checked, not a finding

| What | Places reviewed | Why they are not findings |
|---|---|---|
| SHA-1 cache key (`bookings-api/src/utils/cache.js:7`) | 1 | It keys cached availability answers, and nothing secret depends on it. |
| `crypto.randomUUID()` for user and booking IDs | 2 | Cryptographic generator, used correctly. |
| Session tokens (`platform-auth/lib/sessions.js`) | 1 module | HMAC-SHA256 with a secret that must come from the environment, a random session ID, an expiry check and a constant-time comparison. |
| Request IDs from `Math.random()` (`platform-auth/lib/request-id.js`) | 1 | Used only to correlate log lines. |
| TLS verification | both repos | Never switched off, and outgoing calls default to HTTPS. |
| Key, keystore and env files | tracked files at the scanned commits | None found. |

## Dependencies

bookings-api's only dependency is platform-auth, which the lock file pins to 2.3.0 (`a2a2bff`) and which is covered above. platform-auth has no dependencies, and both use only Node's built-in `crypto`, so there was nothing to check against an advisory database. This machine also had no network access, so no lookup was possible. If public packages are added later, run `npm audit` after `npm ci`. The Node version is not pinned (`"node": ">=20"`) and there is no Dockerfile, so the Node and OpenSSL versions in production are unknown (open question 5).

## Also noticed, outside crypto

- I saw no limit on login attempts at `/login`, so online password guessing is unthrottled.

## Coverage

| Repo | Ref | Commit | Commit date | Raw hits | Note |
|---|---|---|---|---|---|
| bookings-api | origin/main (remote default) | b5e75df | 2025-02-03 | 13 | Clone matches its origin |
| platform-auth | v2.3.0, pinned by bookings-api's lock file | a2a2bff | 2025-01-14 | 16 | The code bookings-api runs |
| platform-auth | origin/main = v2.5.0, comparison only | 6e39330 | 2025-05-20 | 20 | Not run by bookings-api |

**Not covered:**

- Git history: one commit was scanned per ref.
- Deployed configuration: environment variables, ingress rules, the load balancer's TLS policy, encryption at rest.
- Production data stores: the code uses in-memory stand-ins.
- The services that call bookings-api's internal routes, and the old booking site.
- Every service other than bookings-api. The library findings 1 and 5, and finding 3 for versions below 2.4.0, also apply to any other service that uses those functions.

The platform-auth clone has one uncommitted change, a request timeout in `lib/internal-client.js` that has nothing to do with crypto. It is in no release, and I left it untouched.

**Scanner:** weak-crypto-scan 1.0.0, 56 rules.
**Raw output:** three TSV files in the scratch folder beside this project (`../tmp/*.tsv`). Secret-looking values in them are masked, but only on a best-effort basis. Treat the files as sensitive and keep them out of the questionnaire.

## Recommended order of work

1. **Finding 1.** Confirm whether any environment runs on the fallback, then remove it and set a real secret. It comes first because anyone on the internet can reach it unless `/internal/*` is blocked, and it costs money directly.
2. **Finding 2.** A one-line change that closes a hole reachable without an account.
3. **Finding 3.** Move the pin and add re-hash on login now. The migration only moves forward as users sign in.
4. **Finding 4.** Start re-encrypting the stored data. As a data migration, it needs a head start.
5. **Finding 5 and the legacy 3DES module.** Both are fixes in the platform team's library.

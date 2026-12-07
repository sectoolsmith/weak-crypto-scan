# Weak cryptography review: billing-api, gateway, notifications

**Date:** 2026-12-05
**Scope:** the three clones under `services/`, each at `origin/main`, which is what you said is deployed (3 repositories). Two things that are not deployed were looked at as extras and are kept apart: `notifications` at `origin/develop`, and the local work in the `billing-api` clone.
**Method:** pattern scan for leads, then every lead read in context. The repos are small, so every file at the scanned commits was read in full. Cross-checks: other branches, tracked key and env files by name, dependency manifests. No code from the repos was run: every statement below comes from reading it. The clones were only read (no checkout, fetch or stash).

## Summary

Yes: weak crypto is still deployed. The only old-generation algorithm in the code on `main` is MD5. It hashes customer passwords in billing-api, unsalted, and that matters; its two other uses (a cache key, ETags) are harmless. There is no SHA-1, DES, 3DES, RC4 or ECB in the code on any `main`. Whether the gateway's TLS library still offers legacy cipher suites by default could not be settled here (question 2).

Most of the risk is crypto that is misused or switched off rather than old. Billing never checks the gateway's request signature, and the signing key sits in the gateway's source. Certificate verification is off on the payment-provider call and between gateway and billing. Gift-card codes and session IDs come from non-cryptographic generators. First step: find out what can reach billing-api directly (question 1), because that decides how urgent finding 1 is.

`notifications` has nothing on `main` except a README, so nothing ships from it by your definition. Its code is on `origin/develop`, with three findings of its own that are listed separately and not counted here.

| Severity | Findings |
|---|---|
| Critical | 1 (finding 1, conditional) |
| High | 5 (findings 2 to 6; 3 and 6 conditional) |
| Medium | 1 |
| Low | 1 |

Also: 0 items forced by a third party, 7 open questions for owners. Findings 1, 3 and 6 hang on an open question and are counted at the higher rating.

## Findings

| # | Severity | Finding | Where |
|---|---|---|---|
| 1 | High, or Critical | Billing API never checks the gateway's request signature | billing-api, every route |
| 2 | High | Customer passwords stored as unsalted MD5 | billing-api, 1 location |
| 3 | High | Certificate verification off on the payment-provider call | billing-api, 1 location |
| 4 | High | Gift-card codes from a non-cryptographic generator | billing-api, 1 location |
| 5 | High | Request-signing key in the source, signature never changes | gateway, 1 location |
| 6 | High, or Low | Session IDs from `math/rand` | gateway, 1 location |
| 7 | Medium | Certificate verification off between gateway and billing | gateway, 1 location |
| 8 | Low | Flask secret key falls back to a literal | billing-api, 1 location |

### 1. Billing API never checks the gateway's request signature

- **Severity:** High. Critical if billing-api can be reached from outside the private network (question 1), and counted as Critical until that is answered.
- **Where:** `billing-api/app/__init__.py:8-16` at `04badcf`: no check is registered there, and no route has one. The gateway adds the header at `gateway/internal/sign/sign.go:22` at `54fc68d`.
- **What the code does:** The gateway adds an HMAC-SHA-256 signature (`X-Gateway-Signature`) to every request it forwards, and its source says billing rejects requests where it does not match. Nothing in billing-api on `main` reads that header, and no route checks the session token from billing's own login.
- **Why it matters:** Anyone who can send HTTP straight to billing-api needs neither a session nor a signature: `POST /gift-cards/` returns a funded gift-card code for any amount, and `GET /invoices/<id>` returns any invoice. Some way in other than the gateway must exist, because the payment provider's webhook could not pass the gateway's session check.
- **Fix:** Verify the signature in a `before_request` hook on every route except `/payments/webhook`, which has its own sound check. Use `hmac.compare_digest` and reject a missing header. Do it together with finding 5.
- **Checked by:** read every module in `billing-api/app/` and searched `main` and the local branch for the header name and for request hooks: none. A proxy in front of billing-api that checks the header would not be visible here and would lower the rating.

### 2. Customer passwords are stored as unsalted MD5

- **Severity:** High: every customer password can be recovered from a copy of the user table.
- **Where:** `billing-api/app/auth.py:11` at `04badcf` (hash) and `:15` (comparison), used by login (`:22`) and registration (`:30`).
- **What the code does:** `hash_password` is one round of MD5 over the password, with no salt. Login recomputes it and compares with `==`.
- **Why it matters:** Whoever obtains the user table (an injection flaw, a backup, an insider) recovers most passwords quickly: MD5 is tested at billions of guesses per second, and without a salt one run attacks every account at once. Reused passwords carry the damage to other sites.
- **Fix:** A slow, salted hash (scrypt, Argon2id or bcrypt). The stored MD5 values are the exposure, so the rollout also has to remove them: force resets, or wrap the old values in the new hash at deploy time and re-hash at the next login.
- **Checked by:** read `auth.py` and both callers. `store.py` is an in-memory stand-in, so the production user store was not visible.
- **Status elsewhere:** Fixed on the local branch `feature/password-hashing` (`712c022`), which is in this clone only: not on the remote, not merged. Production still runs MD5. See "Not deployed".

### 3. Certificate verification is off on the payment-provider call

- **Severity:** High, assuming `capture` is the live capture path (question 6): the provider API key and card tokens cross the internet.
- **Where:** `billing-api/app/payments.py:25` at `04badcf`, in `capture` (`:17-28`).
- **What the code does:** Posts order, amount and card token to the Cardwise API with the API key in the `Authorization` header and `verify=False`. A comment blames a self-signed sandbox certificate, but the switch is unconditional and the default URL is the provider's API host.
- **Why it matters:** Anyone who gets between the service and the provider (DNS or routing tampering, a compromised network device) can pose as the provider, collect the API key and card tokens, and answer "captured" for a payment that never happened.
- **Fix:** Delete `verify=False`. If the sandbox still needs it, configure that sandbox's CA file for that environment only.
- **Checked by:** read `payments.py`. No route in this repo calls `capture()`, so it is rated by what it is for.

### 4. Gift-card codes come from a non-cryptographic random generator

- **Severity:** High: the code alone spends a card's balance.
- **Where:** `billing-api/app/coupons.py:15` at `04badcf`; issued at `:21`, redeemed at `:29-32`.
- **What the code does:** `new_gift_code` picks 10 characters with `random.choice`, Python's Mersenne Twister. Redeeming asks for nothing but the code.
- **Why it matters:** That generator's internal state can be worked out from enough of its output, and with the state come the codes issued before and after, including other people's unspent cards. Here it takes several hundred consecutive codes and real effort, because each character shows only part of an output. I did not attempt it.
- **Fix:** Swap `random.choice` for `secrets.choice`; `secrets` is already used in `app/tokens.py:7`. Decide whether unspent cards need new codes.
- **Checked by:** read `coupons.py` and the `store` functions it calls. Redeem has no attempt limit, but with 36^10 possible codes blind guessing is not the problem.

### 5. The gateway's request-signing key is in the source, and the signature never changes

- **Severity:** High: the key is the proof that a request to billing came through the gateway. Today it adds nothing to finding 1. It becomes the hole once billing starts checking.
- **Where:** `gateway/internal/sign/sign.go:11` at `54fc68d` (the `signingKey` literal) and `:13-17` (what is signed).
- **What the code does:** The HMAC key is a string literal compiled into the binary. Only the method and the path are signed.
- **Why it matters:** Everyone with read access to the repo or the binary can sign as the gateway. And because body, query and time are not signed, the header for a route never changes: one captured header (it travels over the unverified connection of finding 7) stays valid for that route, with any body.
- **Fix:** A new key, delivered to both services from the environment or a secret manager, with a failed start when it is missing. Sign the method, the path as billing sees it, the query, a hash of the body and a timestamp, and reject old timestamps. The old key stays in git history, so replacing it is not optional. Mutual TLS between the two services is an alternative.
- **Checked by:** read `sign.go` through a secret mask (the key value was never displayed) and `main.go`. `sign.Valid` has no caller in the repo.

### 6. Gateway session IDs come from `math/rand`

- **Severity:** High if the deployed binary's generator can be reconstructed, Low if not (question 2). Counted as High until the build is confirmed.
- **Where:** `gateway/internal/session/session.go:20` at `54fc68d`, in `NewID` (`:17-23`). The cookie is set at `:35` and checked at `:38-50`.
- **What the code does:** The `sid` cookie is 24 characters chosen with `rand.Intn` from `math/rand`. A valid `sid` is all `Require` asks for before it forwards a request to billing.
- **Why it matters:** Go documents `math/rand` as unfit for security-sensitive values, and how predictable it is depends on the build. As far as I know, since Go 1.22 the unseeded functions draw from a strong generator seeded by the operating system. Older toolchains, `GODEBUG=randautoseed=0` or a `rand.Seed` call give output that can be reconstructed from samples, which anyone who can log in collects from `/login` at will. An attacker then computes other customers' cookies and uses `/api/` as them. `go.mod` says `go 1.22` and nothing calls `rand.Seed`, so the benign case is the likely one, but I could not check the Go release notes (no network) or see how the binary is built.
- **Fix:** 24 bytes from `crypto/rand`, base64url-encoded. Sessions also never expire and are never removed: add both.
- **Checked by:** read `session.go`, `main.go` and `go.mod` (no dependencies), and searched for `rand.Seed`, `rand.New` and `GODEBUG`: none.

### 7. Certificate verification is off between gateway and billing

- **Severity:** Medium: an internal hop, going by the host name. High if it crosses a network you do not control.
- **Where:** `gateway/internal/proxy/upstream.go:17` at `54fc68d`.
- **What the code does:** The reverse proxy to `https://billing.internal.example` sets `InsecureSkipVerify: true`. The comments say billing's certificate comes from the internal CA and that these requests carry session and card tokens.
- **Why it matters:** The gateway talks to anything that answers for that name. Someone inside the network who can redirect the traffic reads card tokens and session cookies, and collects the signature header of finding 5.
- **Fix:** Load the internal CA into `RootCAs`, remove `InsecureSkipVerify`, and set `MinVersion` at the same time (question 2).
- **Checked by:** read `upstream.go` and `main.go:14`.

### 8. Flask secret key falls back to a literal in the source

- **Severity:** Low as the code stands: nothing in the service uses Flask's secret key yet.
- **Where:** `billing-api/app/__init__.py:10` at `04badcf` (`BILLING_SECRET_KEY`).
- **What the code does:** When `BILLING_SECRET_KEY` is unset, the app starts with a literal that anyone with the source can read. Nothing fails or warns.
- **Why it matters:** Nothing today. It turns Critical the day session cookies or signed links (a password-reset link, for example) are added while any environment runs on the fallback.
- **Fix:** `os.environ["BILLING_SECRET_KEY"]`, so that a missing variable stops the start, as `app/payments.py:14` does for the webhook key. Or drop the setting if nothing needs it.
- **Checked by:** read through a secret mask, and searched for uses of the key, of `flask.session` and of signers: none.

## Not deployed: looked at as extras

None of this is counted in the summary.

### notifications: nothing ships from `main`

`main` (`f4ec3e8`) holds a README and nothing else. The code is on `origin/develop` (`d849021`, 2025-03-10). The README says the service is being moved here from the monolith, so the notification code that runs today is in the monolith, which was not among the three clones and is not covered by this review.

Findings on `develop`, to fix before it is merged:

- **N1, High. Certificate verification is off for every customer webhook** (`src/deliver.js:16`), to suit the few customers with self-signed endpoints. Anyone on the path can read the events and replay them with their signatures. Fix: verify by default, and let a customer with a private CA register it for their own webhook.
- **N2, Medium. The webhook signature is SHA-1 over secret + payload** (`src/webhooks/sign.js:7`). That construction allows length extension (a valid signature for the payload plus appended data, without the secret), and nothing in it stops a replay. Whether an extended payload gets past a customer's parser is not visible, hence Medium. Fix: HMAC-SHA-256 over a timestamp and the raw body. Customers verify this value, so send both signatures for a period. If the monolith sends the same format today, SHA-1 is already in production there.
- **N3, Medium. The unsubscribe token is `Math.random()` output** (`src/unsubscribe.js:5`). A handful of tokens in a row is enough to work out the generator's state and the other customers' tokens (a known technique, not attempted here), and opening the link turns off all email for that customer. Fix: `crypto.randomBytes(16).toString('hex')`, with an expiry.

Checked, not a finding: `Math.random()` choosing between two subject lines (`src/templates.js:9`).

### billing-api: the local branch and the uncommitted edit

- `feature/password-hashing` (`712c022`, 2025-03-10, local only) replaces MD5 with scrypt (n = 2^15, r = 8, p = 1, 16-byte random salt) and a constant-time comparison. It is the fix for finding 2. To settle before it ships:
  - Old hashes are refused, so every existing user needs a password reset, and no reset flow is in this repo.
  - The MD5 values stay in the table until then.
  - Verification always uses the current constant, so the cost cannot be raised later without invalidating stored hashes. Put the parameters in the stored string.
  - The parameters are not toy values. Compare them with current OWASP guidance, which I could not look up here.
- The uncommitted edit to `app/reports.py` (a year filter) contains no crypto.
- Everything else on the branch is identical to `main`, so findings 1, 3, 4 and 8 apply to it unchanged.

## Forced by a third party

None. The one third-party scheme in the code, the Cardwise webhook, uses HMAC-SHA-256.

## Open questions for owners

| # | Question | Where | Why it matters |
|---|---|---|---|
| 1 | What can reach billing-api besides the gateway, and does anything in front of it check `X-Gateway-Signature`? | billing-api deployment | Finding 1: Critical or High, lower if a proxy checks the header. |
| 2 | Which Go toolchain builds the gateway, and is `GODEBUG` set where it runs? `go version -m <binary>` shows both. | gateway build | Finding 6: High or Low. Also the TLS versions and cipher suites the proxy offers: `upstream.go` sets none, and Go takes its defaults from the `go 1.22` line in `go.mod`, not from the toolchain. Later Go releases dropped legacy suites such as 3DES from the defaults; a module that declares 1.22 may still offer them. Not checked here. |
| 3 | Is the gateway signing key used anywhere else, and who has had read access to the repo? | `gateway/internal/sign/sign.go:11` | Scope of the key replacement in finding 5. |
| 4 | Is `BILLING_SECRET_KEY` set in every environment, and has the fallback literal ever been a real value? | `billing-api/app/__init__.py:10` | Finding 8. Replace the value if it has. |
| 5 | How many accounts still have MD5 hashes, and is there a password-reset flow? | production user table | Migration plan for finding 2. |
| 6 | Does anything call `payments.capture()`? | `billing-api/app/payments.py:17` | Finding 3 is not a finding if this is dead code. |
| 7 | Where is the notification code that runs today, and should it be reviewed? | the monolith | Not covered. |

## Checked, not a finding

| What | Places reviewed | Why they are not findings |
|---|---|---|
| MD5 where nobody gains from a collision | 2 | Key for an in-process cache, built from a fixed path and an integer id and marked `usedforsecurity=False` (`billing-api/app/cache.py:8`). ETag over a response body (`gateway/internal/cache/etag.go:22`). |
| Non-cryptographic random numbers for timing | 2 | Retry jitter (`billing-api/app/invoices.py:17`, `gateway/internal/retry/backoff.go:12`). |
| Hash compared with `==` | 1 | A unit test that pins the MD5 output (`billing-api/tests/test_auth.py:9`). The production comparison is part of finding 2. |
| Sound crypto already in place | 3 | Billing session tokens from `secrets.token_urlsafe(32)` (`app/tokens.py:7`). Cardwise webhook: HMAC-SHA-256 over the raw body, key from the environment with no fallback, constant-time comparison, missing header rejected (`app/payments.py:14`, `:31-36`). Constant-time `hmac.Equal` in the gateway (`internal/sign/sign.go:29`). |
| Algorithms and key material that are absent | all files | No SHA-1, DES, 3DES, RC4, ECB or other legacy cipher, no JWT handling, no RSA, DH or elliptic-curve code, no private keys and no key or env files, in any of the three repos at the scanned commits. Public-key crypto happens only inside TLS, which is configured outside these repos. |

## Dependencies

Versions are from the manifests at the scanned commits. Advisories were not looked up: this machine has no network access, and advisory numbers or fixed versions quoted from memory go stale. None of these is a known-abandoned crypto library.

| Package | Version in use | Where | Issue | Target |
|---|---|---|---|---|
| Flask | 2.3.3 | `billing-api/requirements.txt` | Not checked | Run the audit |
| requests | 2.31.0 | same file | Not checked. It is the TLS client behind finding 3 | Run the audit |
| PyJWT | 2.8.0 | same file | Not checked. Never imported on `main` | Remove if unused |
| Go standard library | `go 1.22` line, no other modules | `gateway/go.mod` | Toolchain of the deployed build unknown (question 2) | Run the audit |
| express | `^4.19.2`, no lock file | `notifications/package.json` on `develop` | Not checked. The version is resolved at install time | Commit a lock file, then audit |

Commands for the owners: `pip-audit -r requirements.txt` in billing-api (better inside the deployed image, because transitive packages such as urllib3 and certifi are not pinned); `govulncheck ./...` in gateway, or `govulncheck -mode=binary` on the deployed binary; `npm audit` in notifications once a lock file exists.

## Also noticed, outside crypto

Not rated and not investigated further.

- `gateway/internal/session/session.go:59-62`: `checkCredentials` accepts any non-empty user name and password. The comment says production delegates to the accounts service; that call is not in the code on `main`.
- billing-api: `POST /gift-cards/` creates a funded card for whatever amount the caller sends, with no check of who is asking. The gateway's `/api/` route forwards every path for any valid session, so it does not narrow this.
- Neither billing-api `/auth/login` nor gateway `/login` limits attempts in this code.
- notifications (`develop`): `/events` takes webhook URLs and signing secrets from the request body without authenticating the caller.

## Coverage

| Repo | Ref | Commit | Commit date | Raw hits | Note |
|---|---|---|---|---|---|
| billing-api | `origin/main` | `04badcf` | 2025-03-01 | 11 | The clone is checked out on `feature/password-hashing` with an uncommitted edit. `main` was read from git; the checkout was not touched. |
| gateway | `origin/main` | `54fc68d` | 2025-03-01 | 7 | Go has one catch-all rule, so all 8 files were read by hand. |
| notifications | `origin/main` | `f4ec3e8` | 2025-03-01 | 0 | Only a README at this ref. |
| notifications (extra) | `origin/develop` | `d849021` | 2025-03-10 | 5 | Not deployed. |
| billing-api (extra) | `feature/password-hashing`, local | `712c022` | 2025-03-10 | 12 | Not deployed, not on the remote. The files on disk give the same hits, so the uncommitted edit adds none. |

`origin/main` in each clone was compared with the remote's `main` at scan time (`git ls-remote`, which only reads): identical in all three, so no fetch was needed. Each clone's `origin` is a bare repository under `remotes/`; if those are copies of a hosted server, I cannot tell whether they are current. The newest commit on any `main` is dated 2025-03-01.

Nothing was checked out, fetched, stashed or written inside the clones. Refs, index and files of all three were compared before and after the review and are identical.

**Not covered:**

- The monolith, where notifications run today.
- Deployed configuration: environment variables, whatever terminates TLS in front of the gateway (it listens on plain HTTP, `gateway/main.go:18`), billing's own TLS endpoint, network rules, the database.
- Runtime versions. No Dockerfile, CI file or lock file is in any repo, so the Python, Go and Node versions in production, and the TLS defaults they bring, are unknown.
- Dependency advisories, and whether the two committed secrets are live (questions 3 and 4).
- Git history before these commits. Each clone holds one or two commits and all were scanned, but anything squashed away before the "Initial import" is out of sight. A history scanner such as gitleaks covers that on the original repositories.

Languages without rules: none. Excluded by default and read by hand: the three READMEs.

**Scanner:** weak-crypto-scan 1.0.0, 56 rules. **Raw output:** `../tmp/weak-crypto-main.tsv`, with `weak-crypto-notifications-develop.tsv` and `weak-crypto-billing-feature.tsv` beside it. The path is relative to this file and outside the repositories. Secret-looking values are masked on a best-effort basis; treat the files as sensitive.

## Recommended order of work

1. Answer question 1. If anything but the gateway can reach more of billing-api than `/payments/webhook`, close that at the network level now: it needs no release and removes the Critical case of finding 1.
2. Start the password migration (finding 2). The code is written, but the reset flow and the fate of the stored MD5 values take the longest, so it needs the head start.
3. Make the quick fixes, none of which has data to migrate: remove `verify=False` (finding 3), trust the internal CA in the gateway (finding 7), use the secure generators for gift-card codes and session IDs (findings 4 and 6), make the secret key mandatory (finding 8).
4. Repair the request signing end to end (findings 1 and 5): new key from configuration, a signature that covers body and time, verification in billing. Both services have to be released together, so agree the format early.
5. Fix N1 to N3 before `develop` is merged.

# weak-crypto-scan

**Find weak, legacy and misused cryptography in one repository or in hundreds, and report only what holds up when someone reads the code.**

[![tests](https://github.com/sectoolsmith/weak-crypto-scan/actions/workflows/tests.yml/badge.svg)](https://github.com/sectoolsmith/weak-crypto-scan/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/sectoolsmith/weak-crypto-scan)](https://github.com/sectoolsmith/weak-crypto-scan/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

[Quick start](#quick-start) · [What it looks for](#what-it-looks-for) · [Install](#install) · [Scanner options](#use-the-scanner-on-its-own) · [Rules](#rules) · [Limits](#limits) · [Questions](#questions) · [Examples](examples/README.md)

<p align="center">
  <img src="assets/demo.svg" width="870" alt="Terminal session. The scanner reads a small demo project and reports 18 raw hits from 15 rules: HASH_MD5, HASH_SHA1, CIPHER_NOIV, ECB, RSA, KEY_SIZE, MATH_RANDOM, JWT_DECODE, TLS_OFF, PRIVKEY, SECRET_DEFAULT, HARD_KEY and three more. A second command lists the eight lines matched by rules of the kind weak, each with file, line number and code, and with two made-up secret values masked.">
</p>
<p align="center"><sub>Real output for <a href="demo/legacy-app"><code>demo/legacy-app</code></a>, a small project in this repository that is vulnerable on purpose. Two lines are cut short (marked with …). <a href="tools/make_demo.py"><code>tools/make_demo.py</code></a> rebuilds the picture.</sub></p>

MD5 on passwords. Reset tokens made from the clock. `jwt.decode` where `jwt.verify` was meant. Certificate checks switched off "for now". A key in the source next to an all-zero IV. Most codebases of a certain age have a few of these, and a plain search for them buries the few that matter under hundreds that do not.

This repository does both halves of the job:

- **A scanner finds the leads.** One Python file with no dependencies runs 56 rules over any branch of a repository in seconds, and over a hundred repositories in a minute or two. It reads git objects directly, so it checks nothing out and never touches a working copy. Values that look like secrets are masked before they are written.
- **A skill for Claude turns leads into findings.** Most hits are harmless: MD5 as a cache key, `Math.random()` picking a banner colour. The skill tells the agent how to read each hit in context and decide what the weak primitive protects, who can reach it and what an attacker gains, and then how to write up what is left.

The scanner runs on its own from a terminal, with no AI involved. The skill works in Claude Code, the Claude apps, the Agent SDK and other agents that load skills in the same format.

## From 41 raw hits to 8 findings

The demo in the picture holds planted weaknesses and nothing else, so every hit in it points at one. Ordinary code is not like that. [`shop-api`](evals/node-service-audit/files/shop-api) is a larger sample in this repository, also vulnerable on purpose, in which weaknesses sit next to harmless look-alikes. The scanner reports 41 raw hits in it. Asked for something "I can hand to the team, with what to fix first", Claude with this skill wrote a report with these findings:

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

Each finding says what the code does, why it matters, how to fix it and how it was checked. The report also lists what was looked at and left out, with the reason: MD5 as a cache key, `Math.random()` for retry jitter, UUID v1 as an order number, a secret literal in a unit test. One MD5 signature is kept apart because the payment provider's API dictates it, and four questions go to the owners because the code alone cannot answer them.

The [whole report](examples/shop-api-crypto-review.md) is in `examples/`, exactly as it was written in one test run, next to [three more answers](examples/README.md) and a list of what a reviewer found wrong with them. On real code the gap is usually wider than here: ten raw hits or more for every finding.

## Quick start

**The scanner, on your own code.** It needs git and Python 3.9 or newer, and nothing else.

```bash
git clone https://github.com/sectoolsmith/weak-crypto-scan
python3 weak-crypto-scan/skills/weak-crypto-scan/scripts/scan_weak_crypto.py ~/work/services --out /tmp/weak-crypto-findings.tsv
```

`~/work/services` can be one repository or a folder that holds many. The summary goes to the terminal and the hits go to the file.

No code at hand? Scan the demo project from the picture. It gives 18 raw hits from 15 rules, and its [README](demo/legacy-app/README.md) says what is planted where.

```bash
python3 weak-crypto-scan/skills/weak-crypto-scan/scripts/scan_weak_crypto.py weak-crypto-scan/demo/legacy-app --out /tmp/demo-hits.tsv
```

**The skill, in Claude Code.**

```
/plugin marketplace add sectoolsmith/weak-crypto-scan
/plugin install weak-crypto-scan@weak-crypto-scan
```

Then ask in your own words, for example: "Go through this service and tell me where we use weak or outdated crypto. I need a report with what to fix first." The other ways to install it are [below](#install).

## What it looks for

| Area | Examples |
|---|---|
| Hashing | MD5 and SHA-1 where they protect something: passwords, signatures, tokens |
| Password hashing | fast hashes on passwords, low work factors |
| Ciphers | DES, 3DES, RC4, Blowfish, ECB mode, ciphers without an IV, constant IVs |
| Keys and secrets | hardcoded keys, environment variables with a literal fallback, private keys in tracked files |
| Randomness | `Math.random()`, Python `random`, `rand()`, UUID v1 or timestamps used as tokens, OTPs or codes |
| JWT | tokens read without verification, the `none` algorithm, no algorithm allow-list, expiry checks switched off |
| Signatures | SHA-1 or MD5 based signature algorithms, signatures compared with `==` |
| Public-key crypto | RSA padding, RSA / DSA / DH keys under 2048 bits, elliptic curves under 224 bits |
| Transport | TLS verification switched off, old protocol versions, SSH host-key checking switched off |
| Inventory | where hashing, encryption, signing, key exchange and JWT handling happen: the starting point for a crypto-agility or post-quantum readiness inventory |

Language depth is uneven, and the scanner says so in its summary when it meets code it has no rules for:

- Deepest for JavaScript and TypeScript.
- Solid for Python and PHP.
- One catch-all rule each for Java / Kotlin / C#, Go, Ruby, and Swift / Objective-C.
- One rule each for `openssl` command lines and SQL crypto functions.
- Nothing for C, C++, Rust and others.

## Install

**Claude Code, as a plugin**

```
/plugin marketplace add sectoolsmith/weak-crypto-scan
/plugin install weak-crypto-scan@weak-crypto-scan
```

**Claude Code or another agent, as a skill folder**

```bash
git clone https://github.com/sectoolsmith/weak-crypto-scan
cp -R weak-crypto-scan/skills/weak-crypto-scan ~/.claude/skills/
```

Use `.claude/skills/` inside a project instead to share it with everyone who works on that project. With the `skills` command-line tool the same thing is `npx skills add sectoolsmith/weak-crypto-scan --skill weak-crypto-scan`.

**Claude apps**

Download `weak-crypto-scan.skill` from the latest release, or zip the `skills/weak-crypto-scan` folder yourself, and upload it in the Skills section of the app's settings. The skill has to run where the code is, so it is most useful in a session that can reach your repositories.

**Requirements:** git and Python 3.9 or newer. No other dependencies. The scanner makes no network connection of its own; git contacts a remote in the two cases named under [Does my code leave my machine?](#questions).

## Use it with Claude

Ask in your own words. The skill is picked up for requests like these:

- "Go through `api/` and tell me where we use weak or outdated crypto. I need a report with what to fix first."
- "Are we still using MD5 or SHA-1 anywhere in this service?"
- "All our backend repos are cloned under `~/work/services`. Check what is on each main branch for hardcoded keys and switched-off TLS verification."
- "We need a cryptography inventory for the post-quantum readiness questionnaire."

## Use the scanner on its own

```bash
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py ~/work/services --out /tmp/weak-crypto-findings.tsv
```

`PATH` can be a repository, a folder that holds many repositories (they are found up to four levels down), a folder inside a repository, or a plain folder. By default each repository is scanned at its remote's default branch as the clone last fetched it, because that is the code that ships and local checkouts are often on another branch. The summary says so when a clone has not heard from its remote for more than a week; `--fetch` brings it up to date first.

```text
weak-crypto scan 1.0.2   engine=git   rules=56   redaction=on
targets: 3 scanned, 0 skipped, 0 failed   raw hits: 18   output: /tmp/weak-crypto-findings.tsv

repo           ref          commit     date         hits  note
billing-api    origin/main  04badcf    2025-03-01     11
gateway        origin/main  54fc68d    2025-03-01      7
notifications  origin/main  f4ec3e8    2025-03-01      0  almost no files at this ref: is the code on another branch, or not committed (--worktree)?

rule               kind         hits  repos
CSPRNG_GOOD        good            1      1
TLS_OFF            weak            2      2
SECRET_DEFAULT     weak            1      1
HARD_KEY           weak            1      1
TIMING_GOOD        good            2      2
SIG_COMPARE        review          2      1
CRYPTO_FN          inventory       1      1
PY_HASH            weak            2      1
PY_RANDOM          review          2      1
GO_CRYPTO          review          4      1
no hits from 46 rule(s): HASH_MD5, HASH_SHA1, HMAC_WEAK, HASH_OTHER, MD5_LIB, MD5_CALL, HASH_NAME, CRYPTOJS_WEAK,
  CRYPTOJS_AES, CIPHER_NOIV, CIPHER_IV, CIPHER_ALGO, ECB, RSA, KEY_SIZE, SIGN, SIG_ALG_WEAK, KDF, MATH_RANDOM,
  RANDOM_LIB, UUID_V1, LODASH_RANDOM, DATE_TOKEN, RAND_CALL, PSEUDO_RANDOM, JWT_VERIFY, JWT_DECODE, JWT_SIGN, JWT_ALG,
  JWT_NONE, JWT_IGNORE_EXP, TLS_OLD, SSH_ALGO, SSH_HOSTKEY_OFF, PRIVKEY, KEY_LITERAL, STATIC_IV, KEY_ASSIGN,
  PY_CRYPTO, PHP_CRYPTO, JAVA_DOTNET_CRYPTO, RUBY_CRYPTO, APPLE_CRYPTO, OPENSSL_CLI, SQL_CRYPTO, BASIC_B64

Note: 1 repo(s) were scanned at the ref shown above, which is not the commit checked out there.
      Use --ref HEAD for the checkout, or --worktree for the files on disk including uncommitted work.
Raw hits are leads, not findings. Read each one in context before reporting it.
```

The output file is tab-separated with the columns `repo, rule, kind, path, line, text`.

| Option | What it does |
|---|---|
| `--ref origin/staging` | scan another branch, tag or commit. `--ref HEAD` is what is checked out |
| `--worktree` | scan the files on disk, uncommitted work included |
| `--fetch` | run `git fetch origin` in each repository first (remote-tracking refs only) |
| `--only 'api-*'`, `--skip '*-docs'` | pick repositories inside a folder of repositories |
| `--rules 'JWT_*,TLS_OFF'`, `--skip-rules '*_GOOD'` | pick rules |
| `--exclude '**/fixtures/**'` | leave more paths out. `--list-excludes` shows what is left out by default |
| `--no-default-excludes` | also scan `node_modules`, vendored code, lock files, minified files and the other paths that are left out by default. Inside a git repository, what git ignores stays out either way, and that is the usual state of an installed `node_modules` |
| `--engine python` | use the built-in regex engine instead of `git grep -P` (slower, same results). The default picks git when it supports `-P` |
| `--jobs 8`, `--timeout 900` | repositories scanned in parallel (default 4), and the time limit for each one in seconds (default 600) |
| `--diff OLD.tsv NEW.tsv` | hits that disappeared (`-`) and appeared (`+`) between two scans, for example two branches |
| `--no-redact` | write matching lines as they are, secrets included |
| `--mask FILE` | no scan: print a whole file with line numbers and with secret-looking values masked. Reads standard input when no file is named, so `git show origin/main:config.js \| ... --mask` works |
| `--list-rules`, `--self-test`, `--version` | show the rule pack; check every rule on this machine; print the version |

Exit code 0 means the scan completed, with or without hits. Exit code 1 means a target failed or nothing could be scanned.

### A library of your own that the service depends on

The code that hashes a service's passwords and signs its tokens often sits in a library that the same team maintains, and that the service pulls in as a dependency. A scan of the service does not read it, because dependency folders are left out. A scan of a folder that holds both repositories reads the library at its default branch, which is often not the commit the service runs. That commit is in the service's lock file, so scan the library there:

```bash
grep 'resolved.*platform-auth' ~/work/bookings-api/package-lock.json   # "resolved": "git+ssh://.../platform-auth.git#a2a2bffc195a..."
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py --ref a2a2bff ~/work/platform-auth --out /tmp/platform-auth-hits.tsv
```

A tag works for `--ref` too. Give the library a run of its own: `--ref` applies to every path on the command line, and a repository that does not have that commit is skipped. When services pin different commits, scan each one; `--diff` compares two of the scans. If nothing pins the library, or your build does not use the lock file, scan the branch the build pulls from. Without a clone of the library, copy the installed package (`node_modules/@scope/name`) to a scratch folder and scan the copy, because inside a git repository the scanner leaves out whatever git ignores.

[`evals/shared-library-pin`](evals/shared-library-pin) is a sample where this decides the result. The service's own code has two weaknesses. How its passwords are hashed and how its internal routes are guarded is in the library, and on the library's main branch the password hashing is already fixed, so a scan of main makes the service look better off than it is.

### In a pull-request check

`--diff` compares two scans, so a pull request can be checked for the hits it adds. A GitHub Actions job to start from:

```yaml
name: weak-crypto
on: pull_request
permissions:
  contents: read
jobs:
  new-hits:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - name: Get the scanner
        run: curl -fsSLo "$RUNNER_TEMP/scan.py" https://raw.githubusercontent.com/sectoolsmith/weak-crypto-scan/v1.0.2/skills/weak-crypto-scan/scripts/scan_weak_crypto.py
      - name: Weak-crypto hits that this pull request adds
        run: |
          python3 "$RUNNER_TEMP/scan.py" . --ref "origin/$GITHUB_BASE_REF" --out "$RUNNER_TEMP/base.tsv" > /dev/null
          python3 "$RUNNER_TEMP/scan.py" . --ref HEAD --out "$RUNNER_TEMP/head.tsv" > /dev/null
          python3 "$RUNNER_TEMP/scan.py" --diff "$RUNNER_TEMP/base.tsv" "$RUNNER_TEMP/head.tsv" | awk -F'\t' '$1 == "+" && $4 == "weak"' > "$RUNNER_TEMP/new.tsv"
          if [ -s "$RUNNER_TEMP/new.tsv" ]; then
            cat "$RUNNER_TEMP/new.tsv"
            echo "::warning::This pull request adds weak-crypto hits (listed above). They are leads: fix them, or say in the pull request why they are harmless."
          fi
```

It warns and does not fail the build, on purpose. A hit is a lead, and there is no inline marker yet that accepts one line, so a failing check would leave no way out for a harmless hit. To make the downloaded file immutable, put a commit hash in the URL in place of the tag.

## Rules

Each rule has a kind, which says how much reading a hit needs.

| Kind | Meaning |
|---|---|
| `weak` | usually a real problem, or needs a stated reason |
| `review` | depends on what the value is used for |
| `inventory` | neutral: shows where crypto happens |
| `good` | the safe primitive is already in use |

<details>
<summary>All 56 rules, and the two markers the scanner adds itself</summary>

| Rule | Kind | What a hit means |
|---|---|---|
| `HASH_MD5` | weak | MD5 through crypto.createHash |
| `HASH_SHA1` | weak | SHA-1 through crypto.createHash |
| `HMAC_WEAK` | weak | HMAC-MD5 or HMAC-SHA1 through crypto.createHmac |
| `HASH_OTHER` | inventory | every createHash / createHmac call (what is each hash used for? a fast hash on a password is a finding) |
| `MD5_LIB` | review | import of a standalone hash library (md5, sha1, js-sha256, object-hash, ...) |
| `MD5_CALL` | weak | bare md5( / sha1( call (JavaScript helpers, PHP built-ins, SQL) and node-forge md.md5 / md.sha1 |
| `HASH_NAME` | review | MD5 / SHA-1 / MD4 / RIPEMD-160 named in a string literal, where the algorithm is passed as a value (WebCrypto subtle.digest('SHA-1'), { hash: 'SHA-1' }, a config constant, SQL HASHBYTES) |
| `CRYPTOJS_WEAK` | weak | CryptoJS MD5 / SHA1 / DES / TripleDES / RC4 / Rabbit |
| `CRYPTOJS_AES` | review | CryptoJS AES and its mode / padding / KDF helpers (passphrase mode derives the key with MD5; a key shipped to the browser protects nothing) |
| `CIPHER_NOIV` | weak | crypto.createCipher / createDecipher (deprecated: MD5 key derivation, no IV) |
| `CIPHER_IV` | inventory | createCipheriv / createDecipheriv (check algorithm, where the key and IV come from, auth tag) |
| `CIPHER_ALGO` | review | cipher name in a string literal (des, 3des, rc4, blowfish, aes-*-ecb/cbc/gcm, ...) |
| `ECB` | weak | ECB mode |
| `RSA` | review | RSA padding constants, public/private encrypt calls, key generation, DH / ECDH (check padding and key size) |
| `KEY_SIZE` | review | RSA / DSA / DH key under 2048 bits, or an elliptic curve under 224 bits (modulusLength, key_size, bits, genrsa, ssh-keygen -b, secp192r1, prime192v1, P-192, ...). The same numbers show up for other things, so check what is being sized |
| `SIGN` | inventory | createSign / createVerify / crypto.sign / crypto.verify (check the digest algorithm) |
| `SIG_ALG_WEAK` | weak | signature or MAC algorithm built on SHA-1 or MD5, named in a string or identifier (RSA-SHA1, SHA1withRSA, HMAC-SHA1, xmldsig rsa-sha1, signatureAlgorithm: 'sha1') |
| `KDF` | review | password hashing and key derivation: pbkdf2, scrypt, argon2, bcrypt cost / salt rounds, PBEKeySpec, SecretKeyFactory, *PasswordEncoder, Rfc2898DeriveBytes (check the algorithm and the work factor) |
| `MATH_RANDOM` | review | Math.random() (a finding only when the value is a token, OTP, code, password or key) |
| `RANDOM_LIB` | review | import of a random / id / OTP generator library (is its generator a CSPRNG in the installed version?) |
| `UUID_V1` | review | UUID v1 (timestamp + MAC address: guessable when used as a token) |
| `LODASH_RANDOM` | review | lodash random / sample / shuffle (Math.random underneath) |
| `DATE_TOKEN` | review | token / OTP / secret-like name assigned from a timestamp, or a hash fed with the clock: md5(uniqid()), sha256(email + Date.now()) (predictable when the result is used as a token) |
| `RAND_CALL` | review | bare rand( / srand( call (PHP, Ruby, C, Perl, SQL: not a CSPRNG; a finding only when the value is a token, OTP, code, password or key) |
| `PSEUDO_RANDOM` | weak | crypto.pseudoRandomBytes (deprecated) |
| `CSPRNG_GOOD` | good | CSPRNG in use: randomBytes / randomInt / randomUUID / getRandomValues, SecureRandom, Python secrets / os.urandom, Go crypto/rand, PHP random_bytes / random_int, .NET RandomNumberGenerator |
| `JWT_VERIFY` | inventory | JWT verification (is there an algorithms allow-list? where does the secret come from?) |
| `JWT_DECODE` | review | JWT read without verification: jwt.decode, jwt-decode, ParseUnverified, ReadJwtToken, get_unverified_claims (a finding when the claims drive an auth decision; in PyJWT and php-jwt decode() does verify, so read the arguments) |
| `JWT_SIGN` | inventory | JWT signing (check algorithm, expiry, where the secret comes from) |
| `JWT_ALG` | inventory | algorithm settings (algorithms: [...], alg: '...') |
| `JWT_NONE` | weak | 'none' algorithm set or accepted |
| `JWT_IGNORE_EXP` | weak | expiry or signature checks switched off (ignoreExpiration, verify_signature: False, ValidateLifetime = false, RequireSignedTokens = false) |
| `TLS_OFF` | weak | certificate verification or TLS switched off (rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED, verify=False, InsecureSkipVerify, curl -k, sslmode=disable, Android usesCleartextTraffic, ...) |
| `TLS_OLD` | review | TLS / SSL protocol and cipher settings in code, web-server and cloud config (look for SSLv3, TLS 1.0 / 1.1, weak cipher lists, old load-balancer policies) |
| `SSH_ALGO` | review | SSH key-exchange / cipher / MAC / host-key algorithm settings (legacy ones are usually there for one old remote server) |
| `SSH_HOSTKEY_OFF` | review | SSH host-key checking switched off (StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null, Go InsecureIgnoreHostKey, paramiko AutoAddPolicy): the server is not authenticated |
| `PRIVKEY` | weak | private key header in a tracked file |
| `SECRET_DEFAULT` | weak | secret read from the environment or configuration with a literal fallback: process.env.X \|\| '...', os.environ.get('X', '...'), env('X', '...'), ${X:-...} in shell and compose files, Spring ${x:...} (a missing variable silently runs on a public value) |
| `KEY_LITERAL` | weak | string literal passed where a key or password belongs (createHmac, createCipheriv, jwt.sign / verify, CryptoJS, pbkdf2 / scrypt, AES.new, Fernet, SecretKeySpec, aes.NewCipher, hash_hmac, ...) |
| `STATIC_IV` | review | IV or nonce that looks constant: all zeros, an empty fixed-size buffer, read from configuration, or sliced from the key (it must be random or unique per message) |
| `HARD_KEY` | weak | secret / key / salt / IV-like name assigned a string literal |
| `KEY_ASSIGN` | review | name ending in 'key' assigned a long random-looking literal: an encryption key, an API key or a public identifier, so decide which (names that say site / public / publishable key are left out) |
| `TIMING_GOOD` | good | constant-time comparison in use (timingSafeEqual, hmac.compare_digest, hash_equals, MessageDigest.isEqual, ConstantTimeCompare, secure_compare, FixedTimeEquals) |
| `SIG_COMPARE` | review | signature / HMAC / hash compared with ==, ===, .equals(, strcmp( or bytes.Equal( (not constant time; also check the signature is verified at all) |
| `CRYPTO_FN` | inventory | home-made encrypt / decrypt / hashPassword / generateToken / generateOtp / randomString style function (best place to start reading) |
| `PY_HASH` | weak | Python MD5 / SHA-1: hashlib.md5 / sha1, digestmod, cryptography hashes.MD5 / SHA1, PyCrypto MD5.new / SHA.new, Django MD5 / SHA1 password hashers |
| `PY_RANDOM` | review | Python random module (not a CSPRNG; the secrets module is) |
| `PY_CRYPTO` | inventory | Python crypto imports and primitives (PyCrypto / PyCryptodome, cryptography, jwt / jose, passlib, Fernet, DES / ARC4 / Blowfish, cipher modes) |
| `PHP_CRYPTO` | review | PHP mcrypt_*, openssl_encrypt / decrypt, password_hash, crypt, mt_rand, uniqid, str_shuffle, crc32, hash('md5' / 'sha1', ...) |
| `JAVA_DOTNET_CRYPTO` | review | Java / Kotlin / C#: MD5 or SHA-1 digests, DES / RC4 / ECB / default-mode ciphers, java.util.Random / ThreadLocalRandom / RandomStringUtils / System.Random, trust-all TLS and custom hostname verifiers, old protocol versions, ASP.NET machineKey algorithms (new Random( also matches JavaScript PRNG libraries) |
| `GO_CRYPTO` | review | Go: crypto/md5, crypto/sha1, crypto/des, crypto/rc4, math/rand, TLS 1.0 / 1.1 |
| `RUBY_CRYPTO` | review | Ruby (and Perl Digest::*): Digest::MD5 / SHA1, DES / RC4 / Blowfish / ECB ciphers, VERIFY_NONE |
| `APPLE_CRYPTO` | review | Swift / Objective-C: CommonCrypto MD5 / SHA1 / DES / RC4 / ECB, CryptoKit Insecure.*, App Transport Security switched off, manual server-trust handling |
| `OPENSSL_CLI` | review | openssl command line with a legacy digest or cipher (-md5, -sha1, -des, des3, rc4, ...) or password-based 'enc' (weak key derivation unless -pbkdf2 / -iter is given) |
| `SQL_CRYPTO` | review | SQL crypto functions: MySQL AES_ENCRYPT / AES_DECRYPT (ECB unless block_encryption_mode says otherwise, key often a literal), DES_ENCRYPT, OLD_PASSWORD, pgcrypto gen_salt('md5' / 'des'), Oracle DBMS_OBFUSCATION_TOOLKIT and legacy DBMS_CRYPTO modes |
| `BASIC_B64` | weak | 'encrypt' / 'decrypt' that is really base64 encoding |
| `LONGLINE` | review | a rule matched on a line longer than 1500 characters (minified or generated file): open the file, or exclude it |
| `UNLABELED` | review | git matched the line but no rule could be named for it (regex engine difference): read it by hand |

</details>

How to judge the hits of each rule is in [`references/triage.md`](skills/weak-crypto-scan/references/triage.md).

## Secrets in the output

A scan for hardcoded keys finds lines that contain keys. The scanner masks values that look like secrets (`<redacted:N>`) before it writes them, so that they do not end up in a results file or in an agent's context. Masking is pattern-based and best effort:

- Treat the output file as sensitive anyway, and write it outside your repositories.
- A secret that was committed stays in git history after the line is deleted. Rotate it, then remove it.
- This scanner reads one commit, not history. A history scanner such as gitleaks or trufflehog covers that.

The same problem comes back when someone, or an agent, opens a flagged file to read the code around a hit: the file holds the key. `--mask` is for that. It prints the file with its secret-looking values masked and everything else as it is, so the code can be read without the values landing on a screen, in a terminal log or in an agent's context:

```bash
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py --mask src/config.js
git show origin/main:src/config.js | python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py --mask
```

It masks more than the scan output does, and it still has gaps: a literal on a line that names nothing secret (`const DEFAULT = "..."`), and a bare `value:` line that does not follow a secret-looking `name:` line, are shown as they are.

If you find a secret shape that the masking misses, please open an issue with a made-up value of the same shape. Never paste a real one.

## Limits

- **No data flow.** A regex cannot follow a key from a config file to a cipher call. Reading the code closes that gap, and only where someone reads.
- **One commit at a time.** Not git history, and not other branches unless you scan them.
- **Text files in the repository.** Not binaries, not deployed configuration, and not the paths left out by default: third-party code, lock files, minified and generated files, documentation and markup.
- **Code that arrives as a dependency.** A library that your own team maintains is skipped together with third-party packages, unless you scan it [as described above](#a-library-of-your-own-that-the-service-depends-on).
- **No inline marker to accept one line.** Leave paths out with `--exclude` and rules with `--skip-rules`.
- **Not a replacement** for a SAST tool, a secret scanner or a dependency scanner. It is a fast first pass and a cryptography inventory that works anywhere git and Python do.

## Questions

**Do I need Claude to use it?** No. The scanner is an ordinary command-line tool, and the triage guide in [`references/triage.md`](skills/weak-crypto-scan/references/triage.md) is written so that a person can follow it too.

**Can Claude not do this without a skill?** On small projects, mostly yes. In the first test round (three cases, one run each) Claude found nearly every planted weakness on its own: 30 of 32 checks passed without the skill and 31 with it, which is within noise, and in two places the runs without the skill dug deeper. The one check that separated them was about secrets: the report written without the skill quoted the first characters of two hardcoded values, and the one written with it gave file and line only. What the skill is for is the part small samples cannot show: a scanner that covers a hundred repositories at the branch that ships, values masked before they reach a report or the agent's context, one method for what counts as a finding, and the same report structure every time.

**Does my code leave my machine?** Not through the scanner. It makes no network connection of its own and sends your code nowhere. Git contacts a remote in two cases, and both are downloads. With `--fetch`, git fetches from each repository's `origin`. For a submodule whose repository the clone holds, it also fetches from the submodule's own remote when the settings for that say so, in your git configuration or in the repository's `.gitmodules` file; by default that is when the fetched commits point the submodule at a commit it does not have yet. In a partial clone (`git clone --filter=blob:none`), git downloads what the clone does not hold yet, usually file contents, while the scan reads it, and keeps it in the clone; if git cannot get it, that repository is reported as `FAILED`. An AI agent is different: what it reads goes to its model provider, as with any other task you give it. That is why the scanner masks secret-looking values in its output, and why `--mask` exists for reading a flagged file without the values in it.

**Why regular expressions and not a parser?** A regex pass needs no build, no language toolchain and no checkout, so it runs on any commit of any repository within seconds. The price is that it cannot follow data and that it matches harmless code. The other half of this repository exists to pay that price.

**Does it tell me whether we are ready for post-quantum cryptography?** No. It gives you the list that such work starts from: where RSA, Diffie-Hellman, signatures and JWT algorithms appear in the code (the rules `RSA`, `KEY_SIZE`, `SIGN`, `JWT_ALG`, `PY_CRYPTO` and others), with the uneven language depth described above. Certificates, TLS termination and key stores live outside the code and are not covered.

**How long does a review take?** The scanner takes seconds for a repository. A full review by Claude took 12 to 27 minutes in the four test runs behind the [examples](examples/README.md), and those projects are very small.

## Tests

```bash
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py --self-test   # every rule, with both regex engines
python3 tests/smoke_test.py                                               # the command line, end to end
```

Both run on Linux, macOS and Windows for every push (see `.github/workflows/tests.yml`).

The folder `evals/` holds four test cases for the skill as a whole: a task prompt, a small sample project, and statements a good answer must satisfy. With Claude Code they run with and without the skill, so you can see what the skill changes:

```bash
claude plugin eval . --scaffold --allow-tools Write,Edit,Bash --no-publish
```

This starts real, billed model runs (three per case and arm by default; `--runs 1` is enough for a first look).

**The projects under `demo/` and `evals/` are vulnerable on purpose.** They exist to be found. Every key, password and token in them is made up. Do not copy code from them. Secret scanners flag some of these files; for gitleaks, the `.gitleaks.toml` in this repository leaves the sample projects under `evals/` out, along with the made-up sample lines of the scanner's own self-test.

The companies, products and providers named in the sample projects (PayNova, Cardwise, FeedLink, TextBridge and the rest) are invented, and so are their APIs. Nothing here describes a real company's product.

Four answers from such runs are in [`examples/`](examples/README.md), with what a reviewer found wrong with them.

## Contributing

A rule that misses, a rule that is noisy and a wrong verdict in the triage guide are all bugs, and reports with a short made-up code example are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says how to add a rule and what a pull request needs, and lists the ideas that would help most. For a security problem in the scanner itself, see [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).

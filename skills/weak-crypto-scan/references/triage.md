# Triage guide

How to decide, rule by rule, whether a scanner hit is a finding. Read the first three sections once, then jump to the rule group you are working on.

## Contents

1. [The test every hit has to pass](#1-the-test-every-hit-has-to-pass)
2. [Severity](#2-severity)
3. [Things that are usually not findings](#3-things-that-are-usually-not-findings)
4. Rule groups
   - [Hashing](#hashing): `HASH_MD5` `HASH_SHA1` `HMAC_WEAK` `HASH_OTHER` `MD5_LIB` `MD5_CALL` `HASH_NAME` `CRYPTOJS_WEAK` `PY_HASH`
   - [Password hashing and key derivation](#password-hashing-and-key-derivation): `KDF`
   - [Ciphers](#ciphers): `CIPHER_NOIV` `CIPHER_IV` `CIPHER_ALGO` `ECB` `CRYPTOJS_AES` `STATIC_IV` `BASIC_B64`
   - [Keys and secrets](#keys-and-secrets): `HARD_KEY` `KEY_ASSIGN` `KEY_LITERAL` `SECRET_DEFAULT` `PRIVKEY`
   - [Randomness](#randomness): `MATH_RANDOM` `RANDOM_LIB` `UUID_V1` `LODASH_RANDOM` `DATE_TOKEN` `RAND_CALL` `PSEUDO_RANDOM` `PY_RANDOM` `CSPRNG_GOOD`
   - [JWT](#jwt): `JWT_VERIFY` `JWT_DECODE` `JWT_SIGN` `JWT_ALG` `JWT_NONE` `JWT_IGNORE_EXP`
   - [Signatures and comparisons](#signatures-and-comparisons): `SIGN` `SIG_ALG_WEAK` `SIG_COMPARE` `TIMING_GOOD`
   - [Public-key crypto](#public-key-crypto): `RSA` `KEY_SIZE`
   - [Transport](#transport): `TLS_OFF` `TLS_OLD` `SSH_ALGO` `SSH_HOSTKEY_OFF`
   - [Home-made helpers](#home-made-helpers): `CRYPTO_FN`
   - [Other languages and tools](#other-languages-and-tools): `PY_CRYPTO` `PHP_CRYPTO` `JAVA_DOTNET_CRYPTO` `GO_CRYPTO` `RUBY_CRYPTO` `APPLE_CRYPTO` `OPENSSL_CLI` `SQL_CRYPTO`
   - [Pseudo-rules](#pseudo-rules): `LONGLINE` `UNLABELED`
5. [What to use instead](#5-what-to-use-instead)
6. [Keeping perspective](#6-keeping-perspective)

---

## 1. The test every hit has to pass

A weak primitive is only a problem when something depends on it. For each hit, answer:

1. **What does it protect?** Follow the value. Where does the hash, token or ciphertext go, and what does the code trust it for?
2. **Who can reach it?** Anyone on the internet, a logged-in user, another service on the same network, or nobody (a build script, a migration).
3. **What does an attacker gain?** State it as an action: "forge a payment callback", "log in as another user", "predict the next reset code". If you cannot name the action, you do not have a finding yet.

Then read far enough to be sure. The usual traps:

- The weak call sits in a helper. Find the callers; the helper is only as bad as its most sensitive use. When nothing in the scanned code calls it (a library module, a service whose routes live in another repo), rate it by what it is for, going by its name, its comments and where it sits, and say that the callers were not visible. Do not call it dead code unless you can see that it is.
- A check that looks missing is done one layer up, or a check that looks present is never called.
- The line is in a file that is not shipped: tests, fixtures, seed data, examples, an abandoned folder. Confirm with imports or the build config before you drop it, because "legacy" folders are sometimes still routed.
- The same line exists in many repos. Judge it once, then confirm each copy is used the same way.

Write the answers down as you go. They become the "why it matters" and "how it was checked" lines of the report.

## 2. Severity

Rate by what the attacker gains and how reachable it is, not by how bad the algorithm's name sounds.

| Severity | Typical cases |
|---|---|
| **Critical** | A live secret or private key in the repo that signs sessions or tokens, or guards money or personal data. A token accepted without signature verification, or with `none`, where it drives authentication. Predictable values that let an anonymous attacker take over accounts (reset codes, session IDs). A public webhook or callback that can be forged to mark an order paid, move money or change an account, because its signature check is missing or can be skipped. |
| **High** | Passwords stored with a fast or unsalted hash. Encryption of sensitive data with a hardcoded key, ECB, or a fixed IV. Non-cryptographic random numbers for OTPs, reset tokens, API keys or vouchers with money value. Certificate verification switched off on a connection that carries credentials or personal data over an untrusted network. A webhook or callback whose signature is never checked, when a forged call does less than the Critical case above. |
| **Medium** | The same weaknesses behind a meaningful barrier: internal-only service, authenticated admin feature, short-lived low-value token. Signature comparison that is not constant time. Low password-hash work factor. TLS 1.0 / 1.1 still enabled. RSA 1024. An environment-variable fallback to a literal secret that production does not actually use. |
| **Low** | Weak primitive with little to gain: SHA-1 HMAC on an internal integration, MD5 in a non-adversarial integrity check that should still move, legacy algorithm kept for one old peer with a plan to retire it. |
| **Info / not a finding** | No security purpose at all. Record the count and the reason, do not list each one. |

Predictable values appear in two rows. Critical is for a value the attacker can work out directly, such as a hash of an email address and the time. High is for one they have to guess or reconstruct, such as the output of `Math.random()`. No limit on wrong guesses makes either one worse.

Adjust for exposure. The same hardcoded HMAC key is worse on a public callback endpoint than in a nightly batch job. Say which one it is.

When a rating hangs on a fact the code cannot show (does any environment run on the fallback secret, is the committed key live), do not pick one silently. Report it as conditional, for example "Critical if any environment runs on the fallback, Medium otherwise", count it at the higher rating in the summary, and put the question to the owner. Treat a control that a comment says exists somewhere else the same way, such as a gateway that is said to verify the token first: rate the code as it stands, say what would lower the rating, and ask.

If a secret is committed, the severity depends on whether it is live. When you cannot tell, report it as "committed, unconfirmed whether live", rate it for the live case, and name who can confirm.

## 3. Things that are usually not findings

These account for most raw hits. Check quickly, count them, move on.

- **MD5 or SHA-1 with no adversary**: cache keys, ETags, file de-duplication, sharding, Gravatar URLs, content addressing where a collision gains nothing. (If an attacker could profit from two inputs colliding, such as de-duplicating uploads across users, it is a finding after all.)
- **`Math.random()` and friends for non-secrets**: UI effects, jitter and backoff, sampling, test data, shuffling a carousel, picking a server.
- **Algorithms a third party dictates**: payment gateways, older SSO or SAML peers, OAuth 1.0a, some cloud signature schemes, ecosystem checksums. Not a finding against the team, but report it under "forced by a third party" with the provider named. Check that the weak hash is all the provider asks for; teams often add their own weak comparison or hardcoded key on top, and that part is theirs.
- **Tests, fixtures, examples, generated code, vendored copies.**
- **Algorithm names in deny-lists, comments or migration code** that exists to move away from them.
- **Decoding a token only to read a non-sensitive claim** after it was verified elsewhere, or on the client purely for display.

---

## 4. Rule groups

### Hashing

`HASH_MD5` `HASH_SHA1` `HMAC_WEAK` `MD5_CALL` `CRYPTOJS_WEAK` `PY_HASH` are `weak`; `MD5_LIB` and `HASH_NAME` are `review`; `HASH_OTHER` is `inventory`.

What makes it a finding:

- **Passwords, PINs, security answers** hashed with MD5, SHA-1 or even one round of SHA-256. Fast hashes are brute-forced at billions of guesses per second; salting does not fix that. See the next section.
- **Signatures and integrity where an attacker picks the input**: MD5 or SHA-1 over a document, certificate, licence file or firmware image (collisions are practical for MD5 and demonstrated for SHA-1).
- **Tokens derived by hashing guessable inputs**: `md5(email + timestamp)` as a reset token, `sha1(userId)` as an API key. The weakness is the predictable input, and a stronger hash would not save it. Report it as a predictable token.
- **Home-made MACs**: `md5(secret + message)` or `sha1(message + secret)` instead of HMAC. Length-extension applies to the first form with MD5, SHA-1 and SHA-2, and the second form is only as strong as the hash is against collisions. Rate it by what a forged message would do. Whether an extended message (the original, then padding bytes, then the attacker's addition) gets past the receiver is often hard to tell from the code: Medium when you cannot show it, High when you can and the forged message does damage. A hardcoded or default secret under the construction is a finding of its own, and usually the bigger one.

`HASH_OTHER` lists every `createHash` / `createHmac` call so you can see what the strong hashes are used for too. The classic find here is `createHash('sha256')` or `sha512` on a password: no weak-hash rule fires, and it is still a High.

`HMAC_WEAK`: HMAC-MD5 and HMAC-SHA1 are not broken the way the bare hashes are, because HMAC does not rely on collision resistance. Rate it Low unless the key is also weak, and check whether a provider requires it.

`MD5_LIB`: an import of `md5`, `sha1`, `object-hash` and the like. Follow the import to its uses, then judge those.

`HASH_NAME`: a weak hash named in a string, where the algorithm is passed as a value and no call-shaped rule can see it. Typical cases are WebCrypto (`crypto.subtle.digest('SHA-1', ...)`, `{ name: 'HMAC', hash: 'SHA-1' }`), a config constant that is later handed to `createHash`, and SQL `HASHBYTES('MD5', ...)`. Find the call that receives the name and judge that. The rule also fires when the name is only a label, such as a test title or a column name.

Python's `hashlib.md5(..., usedforsecurity=False)` is the author stating there is no security purpose. Verify it, then drop it.

### Password hashing and key derivation

`KDF` (`review`).

Read each hit for the algorithm and the work factor:

- **bcrypt** cost below 10 is weak; 12 or more is a reasonable target today. Look for the number in the call, a constant, or config. Note bcrypt's 72-byte input limit when the code pre-hashes or concatenates.
- **PBKDF2**: check iteration count and digest. In Java the digest is part of the algorithm name (`SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")`) and the count is in the `PBEKeySpec`. PBKDF2 over HMAC-SHA1 is not broken by SHA-1's collisions, so judge the count. A few thousand iterations is a finding. Current OWASP guidance is in the hundreds of thousands for PBKDF2-HMAC-SHA256; look the number up rather than quoting it from memory.
- **scrypt / Argon2**: check the cost parameters are not toy values copied from a tutorial.
- **Deprecated or unmaintained wrappers**: `bcrypt-nodejs`, PBKDF1 (`PasswordDeriveBytes` in .NET), `PBEWithMD5AndDES`.
- **Encoders that are weak or do nothing**: Spring's `NoOpPasswordEncoder` (stores plain text), `Md5PasswordEncoder`, `ShaPasswordEncoder`, `StandardPasswordEncoder`; Django's `MD5PasswordHasher`, `SHA1PasswordHasher` and unsalted variants (these appear under `PY_HASH`).
- **A hardcoded password or salt passed to a KDF** shows up under `KEY_LITERAL`. A fixed salt shared by all users defeats the purpose of salting.

When legacy hashes are being migrated (verify with the old scheme, re-hash on login), that is good practice. Report how many accounts could still be on the old scheme only if you can see it, otherwise note it as something for the owner to check.

### Ciphers

`CIPHER_NOIV` `ECB` `BASIC_B64` are `weak`; `CIPHER_ALGO` `CRYPTOJS_AES` `STATIC_IV` are `review`; `CIPHER_IV` is `inventory`.

- **`CIPHER_NOIV`**: Node's `createCipher` / `createDecipher` derive the key from the password with one round of MD5 and use no IV. Deprecated for years and removed in current Node releases. Always a finding when it protects anything; also a reliability risk on upgrade.
- **`CIPHER_ALGO`**: a cipher name in a string. DES, 3DES, RC4, RC2, Blowfish and IDEA are legacy. For AES, look at the mode:
  - `ecb`: a finding (also fires `ECB`). Identical blocks encrypt identically, so structure leaks.
  - `cbc`, `ctr`, `cfb`, `ofb`: no integrity. Ask what happens if an attacker flips bits. Without a MAC over IV and ciphertext it is malleable, and CBC with distinguishable padding errors is a padding oracle. Usually Medium, High when the ciphertext comes back from an untrusted party (cookies, URL parameters, tokens).
  - `gcm`, `ccm`, `chacha20-poly1305`: good choices. Check the nonce is unique per message and the auth tag is actually verified on decrypt (`setAuthTag` in Node).
- **`CIPHER_IV`**: every `createCipheriv` / `createDecipheriv`. For each, find where the key comes from (config, KMS, or a literal) and where the IV comes from.
- **`STATIC_IV`**: an IV or nonce that is all zeros, an empty buffer, read from configuration, or cut from the key. A fixed IV makes CBC deterministic and leaks equal prefixes; a repeated nonce in GCM or CTR is far worse, because it lets an attacker recover the keystream and forge tags. False positives: a buffer that is allocated and then filled from a CSPRNG on the next line, and nonces that are not cryptographic at all (CSP nonces read from a request context).
- **`CRYPTOJS_AES`**: `CryptoJS.AES.encrypt(text, "passphrase")` with a string key runs an MD5-based key derivation with one iteration. In browser code, also ask what the encryption is for: a key that ships to the browser protects nothing from the user who holds it.
- **`BASIC_B64`**: a function called encrypt or decrypt that only encodes. It is a finding when callers rely on it for confidentiality.
- **`ECB`** also fires on Python's `MODE_ECB` and on names such as `aes-128-ecb`. ECB to encrypt a single random block (a key-wrap step inside a vetted construction) is the rare legitimate use.

Encrypting passwords instead of hashing them is its own finding even with a good cipher: whoever holds the key reads every password.

### Keys and secrets

`HARD_KEY` `KEY_LITERAL` `SECRET_DEFAULT` `PRIVKEY` are `weak`; `KEY_ASSIGN` is `review`. The output masks the values; judge by name and context, and never print them. To read such a file, use the scanner's `--mask` (SKILL.md, step 4).

- **`KEY_LITERAL`**: a string literal sitting where a key or password belongs, such as `createHmac('sha256', '...')`, `jwt.sign(payload, '...')`, `AES.new(b'...')`, `new SecretKeySpec("...".getBytes(), ...)`. This is usually the real thing. Check that it is not a test double and whether the same literal appears in other repos, which widens the blast radius.
- **`HARD_KEY`**: a secret-like name assigned a literal. More false positives than `KEY_LITERAL`: placeholders (`changeme`, `your-secret-here`), names of secrets rather than secrets (`secretName: 'prod/api/key'`), header or field names, i18n keys, public identifiers. A long random-looking value in non-test code is a finding.
- **`KEY_ASSIGN`**: any other name ending in `key` that holds a long random-looking literal. Three different things land here, and the name plus the vendor's documentation usually tell them apart:
  - an encryption or signing key in a constant (`const KEY = '...'`): a finding, the same as `HARD_KEY`;
  - a secret API key for an outside service (payments, messaging, a partner API): a finding in server code, and worse in code that ships to a browser or a mobile app, where anyone can extract it;
  - a key that is public by design (map tiles, analytics, client-side SDK identifiers): not a finding, though it is worth a line if the provider lets you restrict it by domain or app and nobody has.
- **`SECRET_DEFAULT`**: `process.env.JWT_SECRET || 'literal'`, `os.environ.get('SECRET_KEY', 'literal')`, Laravel's `env('APP_KEY', 'literal')`, `${JWT_SECRET:-literal}` in shell and compose files, Spring's `@Value("${jwt.secret:literal}")`. If the variable is ever unset, the service runs on a value anyone with the source can read. It is a finding even when production sets the variable, because nothing fails loudly when it does not. Higher severity if the literal turns out to be the real production value, which happens when the "default" was pasted from a working environment.
- **`PRIVKEY`**: a private key header in a tracked file. Decide: test fixture generated for the test suite, sample from documentation, or a real key. Check what the key is for (TLS, JWT signing, SSH, a cloud service account) and whether code loads it. Service-account JSON files carry a private key plus the identity it belongs to.

For any committed secret the fix has two parts in this order: rotate it, then remove it and load it from the environment or a secret manager. Deleting the line alone leaves it in history.

Whether a committed secret is live is the question that sets severity. See step 5 of the workflow.

### Randomness

`PSEUDO_RANDOM` is `weak`; `MATH_RANDOM` `RANDOM_LIB` `UUID_V1` `LODASH_RANDOM` `DATE_TOKEN` `RAND_CALL` `PY_RANDOM` are `review`; `CSPRNG_GOOD` is `good`.

The question is always: **is the value a secret, or does someone gain by predicting it?** If yes, it must come from a CSPRNG.

Findings:

- OTPs, verification and reset codes, session or CSRF tokens, API keys, password generation, invite and referral codes, voucher or gift-card codes with money value, temporary passwords, filenames or URLs that act as the only access control ("unguessable link").
- IDs that double as authorisation, where knowing the ID is enough to read the record.
- Tokens built from time (`DATE_TOKEN`): `Date.now()`, `uniqid()`, a timestamp plus a counter, or a hash of any of these, as in `md5(uniqid())` or `sha256(email + Date.now())`. Guessable to within a small window, and hashing does not widen it. The rule also fires on hashes that only have to be unique, such as a file name or a cache-busting key.
- `UUID_V1` used as a secret: v1 embeds a timestamp and node ID, so neighbours are predictable. As a plain database key it is fine.
- Shuffles and draws with money or fairness at stake (prize draws, lotteries, card games).

Not findings: jitter, sampling, A/B bucketing, animation, test data, load balancing, non-secret request IDs.

`RANDOM_LIB`: check the library and the installed version. Some generators are built to be unguessable (`nanoid`, `uuid` v4, `crypto-random-string`), some only promise uniqueness and say so (`shortid`, `uniqid`, `cuid`), some are plain pseudo-random generators (`chance`, `random-js`), and some changed their source of randomness between versions. Read the version in the lock file and the library's own documentation before you call it either way.

A short code is a second weakness on top of the generator. Six digits from a perfect CSPRNG still fall to brute force if nothing limits attempts. When you report an OTP generator, check for an attempt limit and expiry and mention their absence, but keep it as a note unless it was in scope.

`CSPRNG_GOOD` shows where the safe primitive is used. When the same repo has both, the fix is a one-line change and you can say so.

### JWT

`JWT_NONE` `JWT_IGNORE_EXP` are `weak`; `JWT_DECODE` is `review`; `JWT_VERIFY` `JWT_SIGN` `JWT_ALG` are `inventory`.

For every `JWT_VERIFY` hit, check four things:

1. **An algorithm allow-list is passed** (`algorithms: ['RS256']`). Without it, older library versions accept whatever the token header says, which enables `none` and RS-to-HS key confusion. Check the library version in the lock file to know which behaviour applies.
2. **Where the key comes from**: config or a key service, a literal (`KEY_LITERAL`), or an env fallback (`SECRET_DEFAULT`).
3. **The result is used.** A `verify` whose error is swallowed, or whose output is ignored in favour of `decode`, verifies nothing.
4. **Claims that matter are checked**: expiry, plus issuer and audience when several services share a key.

`JWT_DECODE` is a finding when the decoded claims drive a decision: who the user is, what role they have, which tenant they belong to. Trace the token back. If it was verified earlier in the request (middleware, API gateway) the decode is fine; if this decode is the only thing between the request and the decision, it is authentication bypass and Critical.

What `decode` means depends on the library. In `jsonwebtoken` (Node) and java-jwt it skips verification. In PyJWT and firebase/php-jwt it verifies unless told not to (`options={"verify_signature": False}`, which fires `JWT_IGNORE_EXP`). The rule also lists `ParseUnverified` (Go), `ReadJwtToken` (.NET) and `get_unverified_claims` (python-jose). Reading only the header to pick a key by `kid` before verifying is normal.

`JWT_NONE` also matches unrelated `'none'` strings in arrays or `alg`-like fields. Confirm it is a JWT algorithm setting.

`JWT_IGNORE_EXP`: `ignoreExpiration: true`, `verify_signature: False` and .NET's `ValidateLifetime = false` or `RequireSignedTokens = false` are sometimes right (a refresh flow that checks the signature and then applies its own expiry rule) and often not. Read the flow.

`JWT_SIGN`: check that tokens expire, that the algorithm suits the trust model (a shared HMAC secret across many services means any of them can mint tokens for all), and that nothing sensitive is in the payload, which is only encoded.

### Signatures and comparisons

`SIG_ALG_WEAK` is `weak`; `SIG_COMPARE` is `review`; `SIGN` is `inventory`; `TIMING_GOOD` is `good`.

- **`SIG_ALG_WEAK`**: `RSA-SHA1`, `SHA1withRSA`, `HMAC-SHA1`, XML-DSig `rsa-sha1`, SAML `signatureAlgorithm: 'sha1'`, DKIM `rsa-sha1`. SHA-1 signatures are a finding where the attacker influences the signed content. Very often the peer dictates the algorithm (an identity provider, a payment or logistics API, OAuth 1.0a): report those under "forced by a third party", and check whether the peer already supports SHA-256 so the fix is a configuration change.
- **`SIG_COMPARE`**: a signature, MAC or hash compared with `==`, `===`, `.equals(`, `strcmp(` or `bytes.Equal(`. Two separate questions:
  1. *Is the comparison constant time?* If not, it is a timing side channel. Real but hard to exploit over a network; usually Medium or Low. The fix is the language's constant-time compare (listed under `TIMING_GOOD`).
  2. *Is the signature verified at all, and over the right bytes?* While you are there, check that the handler rejects when the header is missing, that it signs the raw request body and not a re-serialised object, and that the key is not a literal. These are worth more than the timing issue. A webhook that skips the check when the signature header is absent is a High, and Critical when a forged call marks an order paid or moves money.
  - In PHP, `==` on hex digests is also subject to type juggling (`"0e123" == "0e456"` is true). Treat loose comparison of hashes in PHP as a finding in its own right.
  - The rule also fires when the result of a hash call is compared directly, as in `md5(password) == stored`. For passwords the comparison is the smaller problem: see Password hashing.
  - False positives: comparing a hash for de-duplication or caching, comparing `sign` in a maths or finance sense, `signature` meaning a UI signature image.
- **`SIGN`**: `createSign` / `createVerify`. Check the digest in the algorithm name and the key size.

### Public-key crypto

`RSA` and `KEY_SIZE` are `review`.

- **Padding**: `RSA_PKCS1_PADDING` for *encryption* is exposed to Bleichenbacher-style attacks when an attacker can submit ciphertexts and observe errors; prefer OAEP. For *signatures*, PKCS#1 v1.5 is still acceptable and PSS is preferred for new work. `RSA_NO_PADDING` is a finding wherever it encrypts or signs application data.
- **`privateEncrypt` / `publicDecrypt`** used as a home-made signature: replace with a real signature API.
- **Key size** (`KEY_SIZE`): RSA, DSA or DH below 2048 bits is a finding (NIST has disallowed these sizes for years); 2048 is today's floor and 3072 or more is the usual choice for keys meant to last. The rule also flags named curves below 224 bits (`secp160*`, `secp192r1` / `prime192v1` / P-192, `sect163*`, `brainpoolP160` / `brainpoolP192`), which are findings too. The rule also matches unrelated sizes (a PBKDF2 output length written as `keySize: 512 / 32`, buffer sizes), so check what is being sized.
- **Named DH groups**: `modp1`, `modp2` and `modp5` are too small.
- **Curves** (`namedCurve`): `prime256v1` / P-256, P-384, X25519 and Ed25519 are fine. Flag anything below 224 bits and unusual curves.

This group is also the inventory for a post-quantum plan: every place that depends on RSA, DH or elliptic curves. Those are not findings today. See section 6.

### Transport

`TLS_OFF` is `weak`; `TLS_OLD`, `SSH_ALGO` and `SSH_HOSTKEY_OFF` are `review`.

- **`TLS_OFF`**: certificate or hostname verification disabled, or TLS turned off. Ask where the connection goes and what travels on it.
  - Finding: production code paths to anything across an untrusted network (third-party APIs, cloud databases, object stores, mail servers), especially with credentials or personal data. A process-wide switch (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `ssl._create_unverified_context` set as default, a global trust-all manager) is worse than a per-request one, since it silently covers every connection the process makes.
  - Lower: internal service-to-service calls with a private CA nobody configured. Still a finding, since the right fix is to trust that CA, but rate by network position.
  - Usually not: local development scripts, test suites against localhost, one-off tooling. Check that a "dev only" flag cannot be switched on in production by a missing environment variable.
  - `sslmode=disable` and `useSSL=false` mean no encryption at all on a database link. Fine for a local socket, a finding across hosts.
  - `usesCleartextTraffic="true"` in an Android manifest allows plain HTTP for the whole app. Expected in a debug manifest; in the main one it is a finding unless a network security config narrows it to named hosts.
  - The rule lists some settings (`checkServerIdentity:`, `CURLOPT_SSL_VERIFYPEER`) whatever their value. Read the value.
- **`TLS_OLD`**: protocol and cipher settings in code, web-server configuration and infrastructure files. Findings: SSLv3, TLS 1.0 or 1.1 enabled, cipher lists with RC4, 3DES, export or NULL suites, old load-balancer or CDN security policies. Most hits are fine (`minVersion: 'TLSv1.2'`), which is why the rule is `review`. A setting in a file is evidence of intent, not of what is deployed.
  - What the code leaves unsaid, the runtime decides. Default protocol versions and cipher suites come from the language and library version, and an old one can still offer what newer ones dropped. In Go, the `go` line in `go.mod` selects the defaults of that release, so a module on an old line can still offer suites that current toolchains removed, such as 3DES; `go version -m BINARY` shows the settings a build runs with. Node, Java and OpenSSL have version-dependent defaults of their own. When the question is whether old crypto is still in use, note the runtime version and check its defaults in the release notes. Do not state from memory which version dropped what.
- **`SSH_ALGO`**: legacy key-exchange, cipher, MAC and host-key names (`diffie-hellman-group1-sha1`, `ssh-dss`, `3des-cbc`, `hmac-md5`, `ssh-rsa`). Nearly always present to reach one old SFTP server. Report as forced by a third party with the peer named, and check that the legacy list is scoped to that host and not set as a global default.
- **`SSH_HOSTKEY_OFF`**: `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`, Go's `InsecureIgnoreHostKey()`, paramiko's `AutoAddPolicy`. The client accepts any server, so whoever sits on the path can pose as it and receive the files, the commands and, with `sshpass`, the password. Very common in deploy scripts. Rate it by what is sent and over which network. The fix is to pin the host key: a `known_hosts` entry kept with the CI secrets, or `ssh.FixedHostKey` in Go.

### Home-made helpers

`CRYPTO_FN` (`inventory`): functions named like `encrypt`, `decrypt`, `hashPassword`, `generateToken`, `generateOtp`, `randomString`.

This is the best place to start reading whole files. A typical helper combines several of the weaknesses above: a literal key, a fixed IV, CBC without a MAC and `Math.random()` for the token. Report the helper once with all its problems, then list its callers to show what depends on it.

Also look for what is absent: an `encrypt` with no matching authenticity check, a `generateToken` with no expiry anywhere near it.

### Other languages and tools

One catch-all rule per ecosystem. They mix weak and neutral patterns, so read each hit against the matching section above.

- **`PY_CRYPTO`** (`inventory`): imports of crypto libraries. `from Crypto` may be PyCrypto (unmaintained, known vulnerabilities) or PyCryptodome (maintained); the requirements file says which. `Fernet` is a sound high-level choice.
- **`PHP_CRYPTO`** (`review`): `mcrypt_*` was removed from PHP and is a finding wherever it still runs. `crypt()` without a modern salt prefix, `mt_rand` / `uniqid` / `str_shuffle` for secrets, and `hash('md5' | 'sha1', ...)` follow the hashing and randomness sections. `password_hash` is the right tool; check the algorithm and cost. `openssl_encrypt` follows the cipher section; note that with a short key PHP pads it with zero bytes silently.
- **`JAVA_DOTNET_CRYPTO`** (`review`): `MessageDigest.getInstance("SHA")` is SHA-1 under its old name. `Cipher.getInstance("AES")` with no mode means ECB with the default provider. `java.util.Random`, `ThreadLocalRandom`, `RandomStringUtils` and `System.Random` are not CSPRNGs. Trust-all `X509TrustManager`s, a `hostnameVerifier` that returns true and `ServerCertificateValidationCallback` returning true are `TLS_OFF` in other words. In ASP.NET, `<machineKey validation="SHA1" decryption="3DES">` sets the algorithms that protect view state and forms tickets. `X509TrustManager` also appears in correct code that pins or loads a custom CA, so read the implementation. The `new Random(` pattern also matches JavaScript PRNG libraries; treat those under randomness.
- **`GO_CRYPTO`** (`review`): importing `crypto/md5` or `crypto/sha1` is a lead, not a verdict. `math/rand` for secrets is a finding; for jitter it is not. `InsecureSkipVerify` is under `TLS_OFF`.
- **`RUBY_CRYPTO`** (`review`): `Digest::MD5` / `SHA1`, legacy `OpenSSL::Cipher` names, `VERIFY_NONE`, `Random.rand`.
- **`APPLE_CRYPTO`** (`review`): CommonCrypto MD5 / SHA1 / DES / RC4 / ECB, CryptoKit's `Insecure.*` (named that way on purpose), `NSAllowsArbitraryLoads` (read the value on the next line of the plist and whether it is scoped to a domain), and manual server-trust handling that accepts any certificate.
- **`OPENSSL_CLI`** (`review`): `openssl` on a command line in scripts, Dockerfiles and CI files. `-md5` or `-sha1` on `req`, `x509`, `ca` or `dgst` means a legacy digest in a certificate or a signature; a fingerprint printed with `-sha1` is harmless. `openssl enc` and the cipher sub-commands derive the key from a password (`-k`, `-pass`) with a single hash round unless `-pbkdf2` or `-iter` is given. When the command takes `-K` and `-iv` from secret variables it is using a key, not a password, and that concern does not apply. Check where the password or key comes from.
- **`SQL_CRYPTO`** (`review`): crypto done inside the database. MySQL's `AES_ENCRYPT` / `AES_DECRYPT` use ECB unless `block_encryption_mode` is changed, and the key is often a literal in the query or in application config. `DES_ENCRYPT` and `OLD_PASSWORD` are legacy. pgcrypto's `gen_salt('md5')` and `gen_salt('des')` are weak password hashes, while `gen_salt('bf', cost)` is bcrypt and fine. Also ask whether the key travels in the query text, because query text ends up in logs.

Languages the pack has no rules for are named in the scan summary. For those, search by hand for the algorithm names in sections 4 and 5 and say in the report that coverage was manual.

### Pseudo-rules

- **`LONGLINE`**: a rule matched on a line longer than 1500 characters. It is almost always a minified bundle, generated code or embedded data. Find out what the file is. If it is third-party or generated, exclude it (`--exclude`) and rerun. If it is the team's own code in one long line, open it and search around the named rules.
- **`UNLABELED`**: git's engine matched a line that the labelling step could not name. Rare. Read the line by hand.

---

## 5. What to use instead

Give the fix in the terms of the code you are looking at. General direction:

| Instead of | Use |
|---|---|
| MD5 / SHA-1 for integrity or signatures | SHA-256 or SHA-3; HMAC-SHA-256 when a key is involved |
| Fast or home-made password hashes | Argon2id, scrypt or bcrypt through the platform's maintained library, with current cost parameters, and re-hash on next login |
| DES, 3DES, RC4, Blowfish, AES-ECB, AES-CBC without a MAC | AES-256-GCM or ChaCha20-Poly1305 with a fresh random nonce per message and the tag verified; or a vetted high-level API (libsodium secretbox, Fernet, Tink) |
| Fixed or derived IV | Random IV or nonce per message from a CSPRNG, stored next to the ciphertext |
| Hardcoded key or env fallback | Load from the environment or a secret manager, fail at startup when it is missing, rotate the exposed value |
| `Math.random`, `rand`, `random.*`, `java.util.Random`, timestamps | The platform CSPRNG: `crypto.randomBytes` / `randomInt` / `randomUUID`, Python `secrets`, `SecureRandom`, Go `crypto/rand`, PHP `random_bytes` / `random_int` |
| `==` on signatures | `crypto.timingSafeEqual`, `hmac.compare_digest`, `hash_equals`, `MessageDigest.isEqual`, `subtle.ConstantTimeCompare`, `CryptographicOperations.FixedTimeEquals` |
| JWT verify without an allow-list | Pass the exact algorithm list; reject `none`; check expiry, issuer and audience |
| RSA 1024, PKCS#1 v1.5 encryption | RSA 3072+ with OAEP, or X25519 / P-256 based schemes |
| Verification disabled | Trust the right CA (a private CA bundle for internal services); keep hostname checking on |
| TLS 1.0 / 1.1, legacy suites | TLS 1.2 as the minimum with AEAD suites, TLS 1.3 where the stack supports it |

When a fix changes stored data or a wire format (re-hashing passwords, re-encrypting records, changing a token format), say so and suggest the migration path: accept both for a period, write only the new one, then remove the old.

## 6. Keeping perspective

People often ask for this scan after reading that "encryption has been broken". Keep the report factual.

- The algorithms flagged here are weak for long-known, specific reasons: MD5 and SHA-1 collisions, short DES keys, RC4 biases, ECB's determinism, predictable generators, missing authentication. None of it depends on a recent breakthrough.
- AES with 128-bit or longer keys, SHA-2, SHA-3, and RSA or elliptic curves at current sizes are not broken by any public classical attack. Do not tell a team to replace them in a hurry.
- **Quantum computers** are the long-term exception for public-key crypto. A large enough one would break RSA, DH and elliptic curves; symmetric ciphers and hashes are affected much less and stay sound at 256 bits. Standards bodies have published post-quantum algorithms and migration timelines. For this report that means: record where RSA, DH and ECC are used (the `RSA`, `SIGN`, `JWT_ALG` and `TLS_OLD` hits are that inventory), note data that must stay confidential for many years, since traffic recorded now could be decrypted later, and present it as planning input, not as vulnerabilities. Check current guidance from the relevant standards body before quoting dates.
- A secret in a repo, a token nobody verifies and a predictable reset code are far more likely to hurt a team this year than any algorithmic break. Order the report accordingly.

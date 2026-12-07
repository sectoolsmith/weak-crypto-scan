# legacy-app

A demo project that is **vulnerable on purpose**: six source files and a key file of a made-up Node.js service, each with a weakness that was planted for the scanner to find. It is the project in the picture at the top of the [main README](../../README.md).

Do not copy code from here. It is meant to be read and scanned, not run: there is no `package.json`, and one of the calls it makes no longer exists in current Node.js. Every value in it is made up, and `tls/server.key` holds a header line and no key.

## Try it

From the root of this repository:

```bash
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py demo/legacy-app --out /tmp/demo-hits.tsv
```

The scanner reports 18 raw hits from 15 rules. The summary goes to the terminal and the hits go to the file.

In a clone, the scanner reads the default branch as it was last fetched, so the summary names this repository, the branch and the commit, and every path starts with `demo/legacy-app/`. Add `--worktree` if you have changed the files and want it to read them from disk. The picture was made from a copy of the project in a repository of its own, which is why its paths are shorter; [`tools/make_demo.py`](../../tools/make_demo.py) does that.

## What is planted

| File | Weakness | Rules that point at it |
|---|---|---|
| `src/accounts.js` | Passwords are stored as unsalted MD5 | `HASH_MD5`, `HASH_OTHER` |
| `src/accounts.js` | The e-mail confirmation code is the SHA-1 of the address, so anyone can compute it | `HASH_SHA1`, `HASH_OTHER` |
| `src/accounts.js` | The password-reset code comes from `Math.random()` | `MATH_RANDOM` |
| `src/config.js` | The encryption key falls back to a literal when the environment variable is missing | `SECRET_DEFAULT` |
| `src/config.js` | The secret that signs sessions is in the source code | `HARD_KEY` |
| `src/http.js` | Certificate checks are switched off for calls to the payment provider | `TLS_OFF` |
| `src/keys.js` | A 1024-bit RSA key pair, and PKCS#1 v1.5 padding for encryption | `RSA`, `KEY_SIZE` |
| `src/session.js` | The session token is decoded and its signature is never checked | `JWT_DECODE` (`JWT_SIGN` shows where tokens are made) |
| `src/vault.js` | DES in ECB mode, through the removed `createCipher` call | `CIPHER_NOIV`, `CIPHER_ALGO`, `ECB` |
| `tls/server.key` | A private key file is tracked in the repository. The file here is a stand-in with a header line and no key, so a careful review will call it a placeholder | `PRIVKEY` |

## What this demo does not show

Here every hit points at something that was planted, because nothing else was put in. Real code is different: most hits are harmless (MD5 as a cache key, `Math.random()` for a retry delay), and telling them apart is the actual work. The sample projects under [`evals/`](../../evals) mix weaknesses with harmless look-alikes, and [`examples/`](../../examples/README.md) shows what the skill makes of them.

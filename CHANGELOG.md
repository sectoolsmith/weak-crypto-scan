# Changelog

Release dates are on the [releases page](../../releases).

## 1.0.1

**Scanner**

- `KEY_SIZE` now flags RSA, DSA and DH keys under 2048 bits. Before, it matched only 512, 768 and 1024, so a 1536-bit key showed up only under the general `RSA` rule.
- `KEY_SIZE` also flags elliptic curves under 224 bits by name: `secp112*` to `secp192*` (including `secp192r1` / `prime192v1` / P-192), the binary curves `sect113*` to `sect193*`, and `brainpoolP160` / `brainpoolP192`.
- Sample lines for both, so `--self-test` checks them with each regex engine. Still 56 rules.

**Docs**

- The README and `references/triage.md` describe the new thresholds.

## 1.0.0

First public release.

**Scanner** (`skills/weak-crypto-scan/scripts/scan_weak_crypto.py`)

- 56 regex rules in four kinds (`weak`, `review`, `inventory`, `good`): hashing, password hashing, ciphers and modes, keys and secrets, randomness, JWT, signatures, public-key sizes and padding, TLS and SSH settings. Deepest for JavaScript and TypeScript, solid for Python and PHP, one catch-all rule each for Java / Kotlin / C#, Go, Ruby and Swift / Objective-C, plus `openssl` command lines and SQL crypto functions.
- Scans one repository, a folder of repositories, a folder inside a repository or a plain folder. Reads any branch, tag or commit straight from git objects without checking anything out. By default it reads each repository's remote default branch as last fetched.
- `--worktree` for the files on disk, `--fetch` to update remote-tracking refs first, `--only` / `--skip` to pick repositories, `--rules` / `--skip-rules` to pick rules, `--exclude` for paths.
- Two regex engines with the same results: `git grep -P`, and a built-in Python engine for machines where git has no PCRE support.
- Secret-looking values are masked in the output (`<redacted:N>`). `--mask` prints a whole file with such values masked, for reading the code around a hit.
- `--diff` compares two scans, for example two branches.
- `--self-test` checks every rule with both engines on the machine it runs on.
- Python 3.9 or newer and git. No other dependencies and no network access.

**Skill** (`skills/weak-crypto-scan/`)

- `SKILL.md`: how to scope the work, run the scanner, verify each lead and match the effort to the request, from a quick answer to a full report.
- A library the team maintains itself and pulls in as a dependency is scanned at the commit the service's lock file pins, not at the library's default branch, and its findings are reported under the library's name. The scanner leaves dependency folders out, so without this step a service can look clean while the code that signs its tokens was never read.
- `references/triage.md`: how to judge the hits of every rule, what is usually harmless, and how to rate what is left.
- `references/report-template.md`: the report structure.

**Repository**

- Plugin and marketplace manifests for Claude Code.
- A demo project that is vulnerable on purpose under `demo/legacy-app`. The picture in the README is the scanner's real output for it, built by `tools/make_demo.py`.
- Four test cases with deliberately vulnerable sample projects under `evals/`, and four unedited example answers under `examples/`.
- Tests on Linux, macOS and Windows.

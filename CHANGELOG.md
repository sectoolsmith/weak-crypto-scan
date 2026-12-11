# Changelog

Release dates are on the [releases page](../../releases).

## 1.0.2

**Scanner**

- When git cannot read a file of the commit that is scanned, the repository is now `FAILED` with both engines, with exit code 1. The usual case is a partial clone (`git clone --filter=blob:none`) on a machine that cannot reach the remote: git downloads a file's content when it is first read, and that download fails.
- Before, the built-in engine (`--engine python`, and the default where git has no PCRE support) passed over such a file and reported the repository as scanned, without the hits of that file. In a partial clone that could not reach its remote, the run could also end in a Python traceback, with no summary and no output file; the results of the other repositories in the run were then lost with it.
- The default engine failed such a repository only where `git grep` itself ended with an error. Where `git grep` names a file it cannot read and carries on, as it does when an object is missing from a damaged repository, the repository counted as scanned. It is `FAILED` now.
- Two more cases in the built-in engine are `FAILED` now. With `--worktree`, when git could not list the files on disk, the repository was reported as scanned, without hits: in a repository that git refuses because another user owns it, for example, or with a damaged index file. And when git gave a file's size as a number so large that Python refuses to read it, as it does for some damaged objects, the run ended in a Python traceback.
- Where git gives the reason for a `FAILED` repository, the reason shown is now one line: git's `fatal:` line, or else its `error:` line. Where git answers that a file's object is missing, the reason of the built-in engine names the file and the object instead. Before, the reason was whatever git wrote first, which could be a warning or several lines. A regex limit that git reported after a warning was then not recognised, and the repository failed where the built-in engine should have taken over. In the summary's table, control characters are now shown as `?`: a reason can name a file, and a file name can hold them.
- `--self-test` checks both engines on a commit that lists a file whose object is missing. `tests/smoke_test.py` also checks partial clones that can and cannot reach their remote, a complete repository about which git reports other errors, a damaged object and a damaged index file, and what each engine makes of answers from git that are cut short or garbled.

**Docs**

- The README, `SKILL.md` and `SECURITY.md` say when git contacts a remote during a scan: with `--fetch`, which the README named already, and in a partial clone. The README and `SECURITY.md` also say what that changes in the clone. Before, the README and `SKILL.md` said "no network access".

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

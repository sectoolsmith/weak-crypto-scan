---
name: weak-crypto-scan
description: Find weak, legacy or misused cryptography in source code. Covers MD5 and SHA-1, DES / 3DES / RC4 / ECB, hardcoded keys and static IVs, Math.random and other non-cryptographic random values used for tokens and OTPs, unverified or none-algorithm JWTs, switched-off TLS verification, SHA-1 signatures, small RSA keys and weak password hashing. Bundles a fast regex scanner that reads any branch of one or many git repositories straight from git, without checking anything out, plus a triage method that turns its raw hits into verified findings. Use this skill whenever the user asks for a crypto audit, a check for weak or old encryption or hashing, a cryptography inventory, a crypto-agility or post-quantum readiness inventory, a sweep for hardcoded keys, a JWT, TLS or password-hashing review, or asks something like "are we still using MD5, SHA-1 or DES anywhere", for one repo, a folder of repos or a whole organisation, even when they never say the word cryptography.
license: MIT
compatibility: Needs git and Python 3.9 or newer on the machine that holds the code. No other dependencies. The scanner makes no network connection of its own. Git contacts a remote only with --fetch or in a partial clone, where it downloads file contents while the scan reads them. Works on macOS, Linux and Windows.
metadata:
  version: "1.0.2"
---

# Weak-crypto scan

Find weak, legacy or misused cryptography in one repository or in hundreds, and report only what you have verified.

The work has two halves and both matter:

1. **A scanner finds leads.** `scripts/scan_weak_crypto.py` runs more than fifty regex rules over any branch of any number of git repositories in seconds. It reads straight from git objects, so it checks nothing out and never disturbs a working copy.
2. **You turn leads into findings.** Most hits are harmless: MD5 as a cache key, `Math.random()` picking a banner colour. A hit becomes a finding only once you have read the code around it and can say what the weak primitive protects and what an attacker gains. Raw hits usually outnumber real findings by ten to one or more. A report that lists raw hits is noise, and a report written without the reading is wrong.

## Files in this skill

Paths are relative to the folder this file is in. Use absolute paths when you run things.

| File | Use it |
|---|---|
| `scripts/scan_weak_crypto.py` | Always. One file, needs only Python 3.9+ and git. |
| `references/triage.md` | Before you judge hits. Rule by rule: what makes a hit a finding, what usually is not one, how to rate it, what the fix is. |
| `references/report-template.md` | When you write the report and the project has no report format of its own. |

## Match the effort to the request

The workflow below is a full audit. Follow all of it when the user asks for an audit, a review or a report.

A narrow question deserves a narrow answer. For something like "are we still using MD5 or SHA-1 in this service?":

1. Run the normal scan. It takes seconds, and its summary still tells you what was covered.
2. Pull the hits that concern the question, for example `grep -iE 'md5|sha-?1' FILE`, and read each one in context as in step 4. From `references/triage.md` you need sections 1 to 3 and the rule groups that fired, not the whole guide. This part does not shrink: "MD5 is used here" is not an answer until you know what it protects. Reading the code is enough for this; do not build test harnesses for a quick answer.
3. Skip step 5 and the report template. Reply in the conversation: the direct answer first, then each place with a line on whether it matters and why (with a severity word when they ask how much each one matters), then what you checked and what you could not see in one or two plain sentences, with no heading or label. Cite files by their path inside the project. Aim for a reply the user can read in a minute, which for a handful of hits is around 300 words. They asked a quick question: per-item write-ups, fix instructions and notes on method bury the answer, so offer those instead of including them.
4. If you came across something serious outside the question, say so in a sentence or two and offer the full review. When it decides how much one of your answers matters, such as a default value in the source for the secret under a signature they asked about, say that as well, with the rating that depends on it. Do not write a file unless they ask for one.

## Workflow

### 1. Settle the scope

Three choices decide what the result means.

- **Which code.** `PATH` can be a repo, a folder that holds many repos (they are found up to four levels down), a sub-folder of a repo, or a plain folder. Pass the folder that holds the repos, not each repo in turn: one run gives one summary. A folder that is not a git repository is scanned as it is on disk. It has no branch or commit, so the report can only say that it describes the files on disk on that date, and the user has to confirm they match what is deployed.
- **Which commit.** The default, `--ref auto`, is the remote's default branch as the clone last fetched it. That is the code that ships, and local checkouts are often on a feature branch, stale or dirty. Use `--ref origin/<branch>` for another branch, `--ref HEAD` for what is checked out, and `--worktree` for the files on disk including uncommitted work.
- **Fetching.** `--fetch` runs `git fetch origin` in each repo first. It updates remote-tracking refs only and leaves working copies and local branches alone, but it needs network access and credentials.

When the request leaves these open, take the defaults and say in the report which commit you scanned. Ask first only when the choice changes what you would touch, such as fetching a few hundred repos.

### 2. Run the scanner

```bash
python3 SKILL_DIR/scripts/scan_weak_crypto.py /path/to/repo-or-folder-of-repos --out /path/to/scratch/weak-crypto-findings.tsv
```

`SKILL_DIR` is this skill's folder. On Windows the interpreter is usually `python` or `py -3`. Write `--out` somewhere outside the repositories you scan, so the result cannot end up in a commit.

Useful variations:

```bash
... --fetch PATH                                 # refresh remote-tracking refs first
... --ref origin/staging PATH                    # another branch, tag or commit
... --worktree PATH                              # files on disk, uncommitted work included
... --only 'api-*,payments' --skip '*-docs' PATH # pick repos inside a folder of repos
... --rules 'JWT_*,TLS_OFF' PATH                 # only some rules
... --exclude '**/fixtures/**' PATH              # leave more paths out
... --list-rules                                 # the rule pack with what each hit means
```

The output is a tab-separated file with the columns `repo, rule, kind, path, line, text`, and a summary on the terminal.

### 3. Read the summary before the hits

The summary tells you whether the scan covered what you think it covered. Check it first, because a quiet repo and an unscanned repo look the same in the hit list.

- **Failed or skipped targets.** Fix or report each one. Never let a repo drop out of the result silently.
- **Notes per repo.**
  - `almost no files at this ref`: the code is not at the commit that was scanned. Usually the default branch is empty and the code lives on another one: find it (`git -C REPO branch -r --sort=-committerdate`) and rescan with `--ref`. If the files were never committed, scan them with `--worktree`. Either way the repo is not covered yet, so do not report it as clean. If the user named that branch as the one that ships, tell them that nothing ships from this repo by that definition, scan the branch that holds the code as an extra, and keep its findings apart from the rest.
  - `not a git repository: these are the files on disk`: the target is a plain folder. The result describes the files as they are now. There is no commit to cite and nothing says whether this is the code that ships, so say both in the answer.
  - `last fetch N days ago`, or `cloned N days ago and never fetched`: the result describes the code as it was then. Rescan with `--fetch`, or say so in the report.
  - `no rules for: Rust (12 files)`: that part of the repo was not covered. Say so, and search it by hand if it matters.
  - `default branch of the remote not known here, scanned the checkout`: this clone does not record which branch the remote treats as default, so you got whatever is checked out. Find the branch that ships (`git -C REPO branch -r`) and rescan that repo with `--ref`.
  - `N submodule(s) not scanned`: a submodule is a repository of its own. Scan its folder as well if the team owns that code.
  - `N repo(s) nested below this folder not scanned`: `PATH` is part of a larger repository and has other repositories inside it. Pass those as paths of their own.
  - `git grep gave up on a very long line`: handled for you by the slower engine. Nothing to do.
- **`SKIPPED: not a git repository`.** A folder next to the repos that holds none. Nothing in it was scanned. Pass it as a path of its own if it holds code.
- **The note about refs.** When the scanned commit is not the one checked out, open files with `git show`, not from the working copy (see step 4).
- **Counts per rule.** Only rules with hits get a row; the others are named on the `no hits from` line, which is worth keeping for the coverage note of an inventory. A `LONGLINE` pile means minified or generated files; add `--exclude` for them and rerun instead of reading them.

### 4. Triage

Read `references/triage.md` now. It holds the judgement calls for every rule group.

Each rule has a kind, and the kind sets the order of work:

| kind | Meaning | What to do |
|---|---|---|
| `weak` | Usually a real problem, or needs a stated reason | Read every hit |
| `review` | Depends on what the value is used for | Filter, then read what could matter. Exception: read every hit of the one-rule-per-language rules (`PHP_CRYPTO`, `JAVA_DOTNET_CRYPTO`, `GO_CRYPTO`, `RUBY_CRYPTO`, `APPLE_CRYPTO`, `OPENSSL_CLI`, `SQL_CRYPTO`), because each packs weak and neutral calls into a single rule |
| `inventory` | Neutral: shows where crypto happens | Use it to find the code worth reading end to end |
| `good` | The safe primitive is already in use | Context: the team knows the right tool, so ask why it was not used elsewhere |

How to work through the file:

- Count before you read: `cut -f2,3 FILE | sort | uniq -c | sort -rn`. Then take one rule at a time.
- Collapse copies. The same helper is often pasted into many repos. Sort on the `text` column, judge the line once and list every location under one finding.
- For big `review` rules such as `MATH_RANDOM`, first pull the hits that sit near security words (`token|otp|passw|secret|code|key|reset|verif|session|salt|nonce|invite|voucher|coupon`), then skim the rest by path. UI, animation, test and seed-data paths almost never hold a finding.
- Read the code at the commit you scanned, with enough context to follow the value: `git -C REPO show COMMIT:path/to/file`. The commit is in the summary. The working copy can differ. For a plain folder or a `--worktree` scan the files on disk are what was scanned, so read those.
- A file with a `HARD_KEY`, `KEY_LITERAL`, `KEY_ASSIGN`, `SECRET_DEFAULT` or `PRIVKEY` hit holds a secret, and opening it the normal way copies the value into your context. Read it through the scanner's mask instead: `git -C REPO show COMMIT:path/to/file | python3 SKILL_DIR/scripts/scan_weak_crypto.py --mask`, or `--mask FILE` for a file on disk. Pipe your own searches for words such as `secret` or `key` through `--mask` in the same way.
- Reading is the standard of proof. Run code only when the verdict hangs on behaviour you cannot settle by reading, such as what a library does by default, and say in the report which claims you ran and which you read. Do not build test harnesses to confirm what the source already shows.
- Start reading whole files at the `CRYPTO_FN` hits. Home-made `encrypt`, `hashPassword` and `generateToken` helpers are where several weak choices tend to meet.

For every hit you keep or drop, be able to answer three questions:

1. **What does it protect?** A password, a session, a payment callback, a download link, or nothing at all (a cache key, a file checksum).
2. **Who can reach it?** An unauthenticated endpoint, a logged-in user, another internal service, or only a developer's laptop.
3. **What does an attacker gain?** Forge a token, recover a password, read data in transit, predict a code. If the honest answer is "nothing", it is not a finding. Follow the path to its end in the code you can see: the route, the lookup, what comes back. When the last step depends on something you could not see, such as the production data store behind an in-memory stand-in or a gateway in front, say what you assumed instead of stating the outcome as a fact.

Then give it one verdict:

- **Finding**: weak, and it protects something. Rate it using the severity guide in `references/triage.md`.
- **Forced by a third party**: a provider's API demands MD5 or SHA-1 signatures, an old server only speaks a legacy cipher. Report it separately with the constraint named, since the team cannot fix it alone.
- **Not a finding**: no security purpose, test or sample code, dead code. Keep a count and the reason per rule so the reader can see it was looked at.
- **Needs the owner**: you cannot tell from the code, for example whether a committed key is still in use. Say exactly what is unknown.

Never report a weakness you have not read in context, and never raise the severity to make a report look fuller.

### 5. Check what a regex cannot see

- **Another branch.** If fixes may be waiting on a staging or release branch, scan it too and compare: `--diff OLD.tsv NEW.tsv` prints hits that disappeared (`-`) and appeared (`+`). A finding fixed on a branch that has not shipped is still live in production, and worth saying so.
- **Dependencies.** Old crypto often sits in a library, not in the code. Read the versions of crypto-related packages from the lock files (JWT, hashing, cipher, TLS and random-ID libraries) and look them up in a live advisory source at scan time, such as the project's own audit tool (`npm audit`, `pip-audit`, `osv-scanner`) or the OSV API. Do not quote advisory IDs or fixed versions from memory: they go stale and a wrong "fixed in" version sends a team to an upgrade that is still vulnerable. Send only public package names and versions to outside services. Also flag libraries that are no longer maintained (for example `crypto-js`, `pycrypto`, `bcrypt-nodejs`, `node-uuid`). If you cannot look anything up (no network, no lock file), do not leave the subject out: list the crypto libraries and versions you saw, say that advisories were not checked, and give the owner the command to run.
- **The team's own shared library.** Token, password and encryption helpers often live in a library that the same organisation maintains and that the service pulls in as a dependency: a git URL or a private registry in the lock file, a package under the organisation's own name. The scan has not covered that code as the service runs it. Dependency folders are left out, and a clone of the library, if one was among the targets, was read at its default branch. So a service can look clean while the code that signs its tokens was never examined, or was examined in a newer version than the one it runs. Look for such a library in the manifest, the lock file and the imports around your hits, then:
  - **Find the commit the service runs.** The lock file names it, where the manifest often gives only a branch or a version range. Read the library's lines as they are, with any user name or token cut out of the URL:
    ```bash
    git -C SERVICE show COMMIT:package-lock.json | grep -n -A3 'LIBRARY' | sed -E 's#//[^/@ ]*@#//#'
    ```
    `--mask` is the wrong tool for this: it takes a full commit id for a secret, and it hides the entry of a package whose name contains a word such as `auth`, `key` or `token`. If nothing pins the library, or the build does not use the lock file, the service runs whatever the library's branch held when it was built: scan that branch, and ask the owner which commit is deployed.
  - **Scan the library at that commit,** not at its default branch: a fix on main does nothing for a service that still pins an older commit, and code that exists only on main is not in the service. Give a clone of the library a run of its own, with an `--out` file of its own: `... --ref PINNED_COMMIT /path/to/library` (a tag works too). A run of its own, because `--ref` applies to every target, and a repository that lacks the commit is reported as skipped. Services that pin different commits need a run per commit. Read the library's files with `git show` as in step 4 and leave its checkout alone.
  - **With no clone, scan the copy the service has.** A copy committed inside the service's repository (a `vendor` folder) can be passed as a `PATH` of its own. An installed copy (`node_modules/@scope/name`, a package in a virtual environment) has to be copied to a scratch folder and scanned there, after you have checked its version against the lock file: inside a repository the scanner skips every file that git ignores, whatever options you pass.
  - **Triage all of it,** not only the file an import led you to. The weak helper is often in the file next to the one you opened, and the service reaches it through the library's own code.
  - **Report it under the library's name and commit.** Say which findings this service reaches, directly or through the library. Give the rest a line each, outside the count of findings, for the services that do use them. When a newer commit of the library already fixes a finding, say so: the service's fix is then to move the pin, with whatever migration that brings. Scan the commit you would move to as well: `--diff` against the pinned scan shows what the move fixes and what it brings in.
  - If you can get at neither a clone nor a copy, name the library and its pinned version under what was not covered.
- **Key and secret files.** `PRIVKEY` finds PEM headers in text files. Also list tracked files by name at the scanned commit, because keystores are binary and env files hold secrets without any crypto keyword:
  ```bash
  git -C REPO ls-tree -r --name-only COMMIT | grep -Ei '(^|/)\.env($|[.-])|\.(pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$|service[-_]?account.*\.json$|credentials.*\.json$'
  ```
  For a plain folder, feed `find PATH -type f` into the same `grep`. Report file names and key names, never values. Check whether any code loads the file, and whether `.gitignore` would have caught it.
- **Is a committed secret live?** That decides the severity, and you usually cannot know from the code. Ask the owner. Compare against a running system only with the user's explicit go-ahead, compare hashes rather than values, and never print either side.
- **Settings outside the code.** TLS policy on a load balancer or CDN, database TLS flags, key sizes of deployed certificates. The scanner sees these only when they are written in files in the repo. Name them as not covered unless you checked them another way. The same goes for what the runtime switches on by default: an old language or library version can still offer what newer ones dropped (see Transport in `references/triage.md`).

### 6. Report

If the project has its own report format (a template, or instructions in its contributor or agent docs), use that. Otherwise use `references/report-template.md`. Either way:

- Lead with the verified findings by severity. Raw hit counts go in a coverage note, not in the headline.
- Write for the people who will fix it. They need the weakness, the place and the fix. Rule names, command lines and scratch paths belong in the coverage note at the end, and the length should be in proportion to the code: a page or two for a small service. When there are many findings, keep every one and shorten the prose: a sentence or two for what the code does and what an attacker gains, one line for how you checked.
- When a rating hangs on something you could not see, such as whether any environment runs on a fallback secret, give both ratings, count the finding at the higher one and put the question to the owner.
- If the user asked what to fix first, end with an order of work and say why each early item is early: reachable without an account, quick to fix, or a data migration that needs a head start.
- For each finding give the location (`repo/path:line` at the commit), what the code does, what an attacker gains, the fix, and how you checked it. One finding per root cause, with every location listed. Give paths relative to the repository: an absolute path from your machine means nothing in the reader's checkout, and it puts a home directory and a user name into a document that gets forwarded.
- Keep **Forced by a third party** and **Checked, not a finding** as their own short sections. They show the reader what was considered.
- State what was scanned (repo, ref, commit, date) and what was not: failed or skipped repos, languages without rules, excluded paths, stale clones, checks from step 5 you did not do. When the user has to answer a wider question than your review covers, such as a questionnaire about all of their services, give the answer for the code you reviewed and say plainly that it says nothing about the rest.
- Say where the raw file is, and that it is sensitive. When the user names a report file without a folder, write it in their current directory, not inside a scanned repository.
- Report first. Open tickets, edit code or rotate anything only when the user asks.

If the request was prompted by news that some algorithm "has been broken", stay factual. Say which primitives in this code are weak and why (collisions, small keys, no authentication, predictable output), and do not repeat a claim you cannot verify.

## Secrets

The scanner masks values that look like secrets (`<redacted:N>`), because hits on hardcoded keys would otherwise copy those keys into a file and into your context. Masking is pattern-based and best effort:

- Treat the output file as sensitive anyway. Keep it out of the repos, out of tickets and out of chats.
- Refer to a secret by where it is and what it is called (`config/app.js:12`, `JWT_SECRET` fallback). Never paste its value into a report, a ticket, a commit message or a reply, even partly.
- To read a file that holds a secret, use `--mask` (step 4). It masks more than the output file does, and it is still best effort: a value on a line with no telling name stays visible. If one shows up anyway, do not repeat it anywhere. It also hides some harmless literals that share a line with a secret-looking name. When a verdict hangs on a value you cannot see, say so rather than opening the file unmasked.
- Use `--no-redact` only when you must see a value to judge a hit, and only on the user's machine.
- A secret that was committed stays in git history after the line is deleted. The fix is to rotate it, then remove it. This scanner reads one commit, not history; a history scanner such as gitleaks or trufflehog covers that.

## What this does not cover

Say these plainly in the report when they apply.

- **No data flow.** A regex cannot follow a key from a config file to a cipher call. The reading in step 4 is what closes that gap, and only where you read.
- **Uneven language depth.** Deepest for JavaScript and TypeScript, solid for Python and PHP, one catch-all rule each for Java / Kotlin / C#, Go, Ruby and Swift / Objective-C, a rule each for `openssl` command lines and SQL crypto functions, and nothing for C, C++, Rust and others (the summary names those).
- **One commit.** Not git history, not other branches unless you scan them.
- **Text files in the repo.** Not binaries, not deployed configuration, and not the paths left out by default: third-party code (`node_modules`, `vendor`), lock files, minified and generated files, and documentation, markup and style files (`.md`, `.html`, `.css`). `--list-excludes` prints the list and `--no-default-excludes` scans those too. Files that git ignores are never scanned inside a repository, so an installed `node_modules` stays out either way.
- **Code that arrives as a dependency.** A library the team maintains itself is skipped together with third-party packages, unless you cover it as in step 5.
- **Not a replacement** for a SAST tool, a secret scanner or a dependency scanner. It is a fast first pass and a cryptography inventory that works anywhere git and Python do.

## Scanner reference

```
scan_weak_crypto.py PATH [PATH ...]      scan (a repo, a folder of repos, a sub-folder, a plain folder)
  --ref REF            commit to scan: branch, tag or sha. Default auto = remote default branch, else HEAD
  --worktree           files on disk instead of a commit
  --fetch              git fetch origin first (remote-tracking refs only)
  --out FILE           output TSV, '-' for stdout. Default weak-crypto-findings.tsv
  --only / --skip      repo-name globs, for a folder of repos
  --rules / --skip-rules   rule-name globs
  --exclude GLOB       extra path exclusion, repeatable
  --no-default-excludes    include vendored, minified and generated files
  --no-redact          do not mask secret-looking values
  --engine git|python  git grep -P (fast) or the built-in engine (same results, slower). Default auto
  -j N, --timeout SEC  parallel repos (4), per-repo time limit (600)
--list-rules           the rule pack
--list-excludes        the paths left out by default
--diff OLD NEW         compare two output files
--mask [FILE ...]      print files, or standard input, with line numbers and secret values masked
--self-test            check every rule on this machine with both engines
```

Exit code 0 means the scan completed, with or without hits. Exit code 1 means a target failed or nothing could be scanned. The two engines give the same rows, so there is no reason to run both. If results look odd on a machine, run `--self-test`: it checks every rule against built-in sample lines with each engine.

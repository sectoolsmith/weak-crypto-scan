# Contributing

Thank you for helping. The project is small on purpose: one scanner file, one skill and two reference documents. Most contributions are one of the kinds below.

One rule applies to all of them: **never paste a real key, password or token, or code you are not allowed to share.** Change the names and make up the values. A made-up line that shows the same pattern is all anyone needs.

## Report a noisy rule or a missed pattern

Open an issue with:

- the rule name (the second column of the output file), or "no rule" for a miss;
- a short made-up code line that shows the problem, and the language or library;
- why the line is harmless, or why it is a weakness.

A wrong or missing verdict in the triage guide is as much a bug as a wrong regex, so those reports are just as welcome.

## Add or change a rule

Rules live in `skills/weak-crypto-scan/scripts/scan_weak_crypto.py`. A new rule needs four things:

1. **A tuple in `_RULES`**: name, kind, what a hit means, and the regex. `<Q>` in a regex stands for any quote character. The kind is `weak` (usually a real problem), `review` (depends on what the value is used for), `inventory` (neutral, shows where crypto happens) or `good` (the safe primitive is in use).
2. **An entry in `_SAMPLES`**: the rule name, lines that must match, and lines that must not match where the boundary matters.
3. **A row in the rule table** in `README.md`.
4. **A note in `skills/weak-crypto-scan/references/triage.md`** on how to judge its hits. A rule without that note produces hits nobody knows how to read.

Patterns must behave the same in PCRE (`git grep -P`) and in Python `re`, because the scanner uses whichever is available. The comment above `_RULES` says what keeps a pattern fast on very long lines. `--self-test` runs every rule with both engines and compares the results.

**Try the rule on real code before you propose it.** Count what it adds on a few repositories you know, and read the new hits. Say in the pull request how many hits it added and how many of them were worth reading. A rule that mostly adds noise costs every user reading time.

## Change the triage guide or the report template

`references/triage.md` and `references/report-template.md` are what the agent reads, together with `SKILL.md`. Changes in wording shift the agent's behaviour in ways that the unit tests cannot see. After a change, run at least one case from `evals/` (the README says how) and read the answer.

## Run the tests

```bash
python3 skills/weak-crypto-scan/scripts/scan_weak_crypto.py --self-test   # every rule, with both regex engines
python3 tests/smoke_test.py                                               # the command line, end to end
```

Both need only git and Python 3.9 or newer. CI runs them on Linux, macOS and Windows.

## Sample projects

The projects under `demo/` and `evals/*/files/` are vulnerable on purpose. If you add to them:

- invent every key, password, token, company and product name, and use `.example` host names;
- do not use strings shaped like a real provider's tokens, because secret scanners and push protection will rightly block them;
- keep them small enough to read in one sitting.

`demo/legacy-app` is the project in the picture at the top of the README, and the picture is real output. `tests/smoke_test.py` knows every hit the demo gives and compares the picture with it. If you change the demo, or a rule change alters what the scanner reports for it, update `DEMO_ROWS` in the test and the table in the demo's README, and rebuild the picture with `python3 tools/make_demo.py` (Linux or macOS).

## Pull requests

- One topic for each pull request.
- Both test commands pass.
- No real secrets, no proprietary code and no scan output (`*.tsv`).
- By contributing you agree that your contribution is licensed under the MIT license of this repository.

## Releasing (maintainers)

The version is in three places that must agree: `VERSION` in the scanner, `version` in `.claude-plugin/plugin.json` and `metadata.version` in `SKILL.md`. Update `CHANGELOG.md`, commit, and push a tag `vX.Y.Z`. The release workflow checks the tag against the scanner's version, runs the tests and attaches `weak-crypto-scan.skill` to the release.

## Ideas that would help

None of these is promised. Each is a good place to start, and an issue to discuss the design first saves work.

- An inline marker that accepts one line with a reason, so that a blocking CI check has a way out for a harmless hit.
- SARIF output, for GitHub code scanning and other viewers.
- An exit code that reflects new `weak` hits, for CI.
- Deeper rules for Java, Kotlin, C#, Go, Ruby and Swift, which have one catch-all rule each today, and first rules for C, C++ and Rust.
- A `pre-commit` hook definition.
- Sample projects in more languages for `evals/`.

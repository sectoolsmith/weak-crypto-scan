# Report template

Use this when the project has no report format of its own. Keep the section order. Drop a section only when it is truly empty, and say "none" where a reader would otherwise wonder whether you looked.

Rules that apply throughout:

- No secret values, not even partly. Name the file, the line and the variable.
- Every finding is something you read in context. Raw scanner hits are not findings.
- One finding per root cause, with all its locations.
- Plain statements. If you are unsure, say what is unknown and who can settle it.
- Written for the people who will fix it. Rule names, command lines and scratch paths stay in the Coverage section, and the length is in proportion to the code: a page or two for a small service. With many findings, keep them all and shorten each one.
- Paths are relative to the repository, never absolute paths from your machine.

---

```markdown
# Weak cryptography review: <scope>

**Date:** <YYYY-MM-DD>
**Scope:** <repos or folder>, <ref> (<N> repositories) <or, for a plain folder: the files on disk on <date>, with no commit to cite>
**Method:** pattern scan for leads, then manual review of every lead in context. <Any cross-checks done: second branch, a shared library at the commit the lock file pins, dependencies, tracked key files. Say which claims you confirmed by running code.>

## Summary

<Two to four sentences: what matters most and what to do first.>

| Severity | Findings |
|---|---|
| Critical | <n> |
| High | <n> |
| Medium | <n> |
| Low | <n> |

Also: <n> items forced by a third party, <n> open questions for owners. <A finding whose rating depends on an open question is counted at its higher rating: say which.>

## Findings

| # | Severity | Finding | Where |
|---|---|---|---|
| 1 | High | <short title> | <repo>, <n> locations |

### 1. <Short title that names the weakness and what it protects>

- **Severity:** <Critical / High / Medium / Low>, <one clause on why: exposure and what is at stake>
- **Where:** `<repo>/<path>:<line>` at `<commit>` <and further locations, or "and n more, listed below">
- **What the code does:** <One or two sentences. Name the primitive and what the value is used for.>
- **Why it matters:** <What an attacker can do, and what they need in order to do it.>
- **Fix:** <The specific replacement in this code's terms. Mention migration if stored data or a wire format changes.>
- **Checked by:** <What you read or compared: callers followed, config read, second branch scanned.>
- **Status elsewhere:** <Optional: already fixed on <branch> and waiting to ship, existing ticket, known to the team.>

<Repeat per finding, most severe first.>

## Forced by a third party

Weak primitives the team cannot change alone. Listed so the constraint is on record.

| What | Where | Required by | Note |
|---|---|---|---|
| <MD5 request signature> | `<repo>/<path>:<line>` | <provider or peer> | <Does the peer offer something stronger? Any weakness the team added on top?> |

## Open questions for owners

| Question | Where | Why it matters |
|---|---|---|
| <Is this committed key still in use?> | `<repo>/<path>` | <Decides whether finding 2 is Critical or Low.> |

## Checked, not a finding

So the reader can see what was considered. Counts, not lists.

| What | Places reviewed | Why they are not findings |
|---|---|---|
| <`Math.random()` calls> | <n> | <UI, jitter and test data. The n that feed tokens are findings 3 and 4.> |

## Dependencies

<Versions come from the lock files; advisories were looked up on <date> in <source>. If nothing could be looked up, keep the section: list the crypto libraries and versions seen, say that advisories were not checked, and name the command to run.>

| Package | Version in use | Where | Issue | Target |
|---|---|---|---|---|

## Also noticed, outside crypto

<Optional. One line each for serious problems you came across that are not cryptography. Not rated and not investigated further.>

## Coverage

| Repo | Ref | Commit | Commit date | Raw hits | Note |
|---|---|---|---|---|---|
| <name> | <ref, or `files on disk` for a plain folder> | <commit> | <date> | <n> | <notes from the scan summary> |

**Not covered:** <failed or skipped repos; languages without rules; excluded paths that matter; clones that were not fetched recently; git history; deployed configuration; any step-5 check that was not done.>

**Scanner:** weak-crypto-scan <version>, <rule count> rules. **Raw output:** `<path to the TSV>`. Secret-looking values are masked on a best-effort basis; treat the file as sensitive.

## Recommended order of work

<Say why each early item is early: reachable without an account, quick to fix, or a data migration that needs a head start.>

1. <Rotate and remove the committed secrets: findings ...>
2. <...>
```

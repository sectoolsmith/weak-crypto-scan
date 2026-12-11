# Security policy

## Reporting a vulnerability in this project

Please do not open a public issue. Use GitHub's private reporting instead: on this repository's page, open **Security**, then **Report a vulnerability**.

This is a small project that is maintained in spare time. Expect a first answer within a week. Fixes go into the next release, and the release notes credit the reporter unless you ask otherwise.

Only the latest release is supported.

## What counts as a vulnerability here

- The scanner runs code or commands that come from what it scans: file contents, file names, branch names.
- The scanner writes anywhere other than the output file it was given and its own temporary files and folders.
- The scanner changes a repository it scans. It is meant to read only. Some changes that git makes for it are expected. With `--fetch` it runs `git fetch origin`, which downloads commits and updates remote-tracking refs, in a submodule as well when git's settings for submodules say so. In a partial clone git stores the file contents that it downloads while the scan reads them. After either, git may run its automatic maintenance (`git maintenance run --auto`, which in older versions of git is `git gc --auto`). Among other housekeeping, that can repack objects and refs, expire old reflog entries, remove the record of a linked worktree whose folder is gone and delete old objects that nothing refers to any more. None of this changes a working copy. A local branch changes only where the repository's own fetch settings write to local branches, as they do in a mirror clone (`git clone --mirror`), where a fetch updates every ref, tags included.

## What does not

- **A weak pattern that the rules miss, or a harmless line that they flag.** That is an ordinary bug. Open an issue.
- **A secret shape that the masking misses.** Masking is best effort and the README says so. Open an issue with a made-up value of the same shape.
- **The projects under `demo/` and `evals/`.** They are vulnerable on purpose.

Never paste a real key, password or token into an issue, a pull request or a discussion, here or anywhere else. If one was committed to your own repository, rotate it first.

## Before you scan code you do not trust

- The scanner never executes the code it scans. It matches text.
- It does run `git` inside each repository: `rev-parse`, `symbolic-ref`, `for-each-ref`, `log`, `ls-files`, `ls-tree`, `cat-file` and `grep`, which only read, and `fetch` when you pass `--fetch`. In a partial clone, git itself runs `git fetch` to download the file contents that are read. Git reads that repository's own configuration when it runs. If you would not run `git log` in a clone because you do not trust who prepared it, make a fresh clone yourself and scan that.
- The output file holds lines of the scanned code. Secret-looking values in it are masked on a best-effort basis, so treat the file as sensitive and write it outside your repositories.
- An AI agent that follows up on the hits reads the flagged files. The scanner's `--mask` mode exists so that it can do that without the secret values. What the agent reads still goes to its model provider.

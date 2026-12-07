---
tags: [audit, multi-repo, git]
max_turns: 40
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

I've got our three backend services cloned under services/ (billing-api, gateway and notifications). Security wants to know whether we're still using weak or old-generation crypto in what's deployed, and what's deployed is whatever is on each repo's main branch. Heads up: I have work in progress in a couple of these clones, so please don't switch branches or touch my changes. Write up what you find in crypto-review.md.

Input files: services, remotes

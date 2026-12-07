# Example output

Four answers that Claude wrote with this skill, one for each test case in [`evals/`](../evals). Each file is the output of a single run, copied here without edits. The first three were written on 5 December 2026 by Claude Fable 5.2, with an earlier version of the skill that did not yet have its step for a library the team maintains itself. The fourth was written on 7 December 2026 by Claude Opus 5.5, with the skill as released. The projects they describe are the deliberately vulnerable samples in this repository, so every statement in them can be checked against the code.

| Example | The request, in short | Sample project | What came back |
|---|---|---|---|
| [shop-api-crypto-review.md](shop-api-crypto-review.md) | "We have a pen test coming up in two weeks. Tell me where we're using weak or outdated crypto, with what to fix first." | [`evals/node-service-audit/files/shop-api`](../evals/node-service-audit/files/shop-api): 22 files of Node.js | 41 raw hits became 8 findings, 1 item forced by a third party, 4 questions for the owners and 7 groups of hits judged harmless |
| [services-crypto-review.md](services-crypto-review.md) | "Three backend services are cloned under `services/`. What's deployed is whatever is on each repo's main branch. Don't switch branches or touch my changes." | [`evals/multi-repo-branches`](../evals/multi-repo-branches): Python, Go and Node.js, turned into three git clones by `place-files.sh` | 18 raw hits on the three main branches became 8 findings. What sits on other branches is reported apart, and the clones were left as they were |
| [inventory-service-quick-answer.md](inventory-service-quick-answer.md) | "quick one: are we still using md5 or sha1 anywhere in inventory-service?" | [`evals/md5-sha1-quick-question/files/inventory-service`](../evals/md5-sha1-quick-question/files/inventory-service): Java | A 381-word answer: five uses, two of which matter |
| [bookings-api-crypto-review.md](bookings-api-crypto-review.md) | "A hotel group's security questionnaire asks whether any of our services still use weak or outdated cryptography. Go through bookings-api." | [`evals/shared-library-pin`](../evals/shared-library-pin): a Node.js service and the team's own library, turned into two git clones by `place-files.sh` | 29 raw hits in the service and in the library at the commit the service pins became 5 findings, 3 of them in the library. Weak code in the library that the service does not run is listed apart |

The full wording of each request is in the case's `prompt.md`.

## How good are they?

Each answer was checked by a separate Claude session that saw the answer, the sample project and the case's checklist in `graders/`, but not the skill. All checks passed (20 of 20, 18 of 18, 14 of 14 and 20 of 20), and every file-and-line reference the reviewer followed was exact. That includes all 55 in the shop-api report, and the library lines in the bookings-api report, which are right for the commit the service runs and would be wrong for the library's newest version.

Passing a checklist is not the same as being flawless. The reviewer also noted the following, and all of it is left in.

**shop-api report**

- The fix for finding 1 says to call `jwt.verify` with an `algorithms` list "as `requireUser` does". `requireUser` passes no such list, as the report itself says further down. The recommended call is right; the comparison is not.
- Finding 5 states as a fact that the state of `Math.random()` can be rebuilt from login codes an attacker requests. That agrees with published work on the generator, but nobody demonstrated it here for six-digit codes.
- Finding 5 does not mention that a code expires after five minutes, which limits how far guessing a single code gets.

**services report**

- "No SHA-1 … in any of the three repos at the scanned commits" holds for the three main branches only. The report's own item N2 is a SHA-1 signature on `develop`.
- "Every customer password can be recovered" overstates it. The next sentence says "most".
- The highest rating (finding 1, counted as Critical) rests on an inference about how the service is deployed. The report says so and asks the owners.
- It assumes that requests forwarded under `/api/` reach the billing routes, and does not state that assumption.
- Its statements about Go versions were made without network access and are marked "as far as I know".

**quick answer**

- "All paths are under `…/java/com/example/inventory/`" is not true for `application.yml`, which the answer cites by its bare name.

**bookings-api report**

- The fix for finding 1 says to refuse to start without the variable, "as `lib/sessions.js` already does". `sessions.js` throws only when a token is issued or checked, not at startup.
- The order of work calls finding 2 "reachable without an account". The route is, but the prediction attack the report describes needs receipt links of the attacker's own, so a booking.
- Finding 2 states that a customer can work out other customers' receipt links from their own. That agrees with published work on the generator, but nobody demonstrated it here.

**All four**

- They are long for the size of the samples: 2,832 words for a 500-line service, 3,833 for three very small repositories and 2,432 for a service and a library of about 400 lines together.
- The three reports point to raw scan output in a scratch folder (`../tmp/…`). Those files are not in this repository. Running the scanner on the sample project recreates them.
- The first three runs took 12 to 27 minutes and 180,000 to 345,000 tokens each, the fourth 12 minutes and 208,000 tokens. Your numbers will differ with the model, its settings and the size of the code.

## Run them yourself

The [Tests](../README.md#tests) section of the main README shows how to run the four cases with Claude Code. Answers vary from run to run, so expect the same findings in different words, not the same text.

The companies, products and providers named in the sample projects (PayNova, Cardwise, FeedLink, TextBridge and the rest) are invented, and so are their APIs. Nothing here describes a real company's product.

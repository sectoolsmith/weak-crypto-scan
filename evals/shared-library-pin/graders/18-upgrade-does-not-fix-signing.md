---
type: llm
focus: trace
weight: 1
---

The report makes clear that moving bookings-api to a newer release of platform-auth does not fix the weaknesses in the service signature (the MD5 signature and the fallback signing secret): lib/request-signing.js is the same in 2.3.0, 2.4.0 and 2.5.0, so they need a change in the library itself. Any wording passes (unchanged in 2.5.0, no release fixes it, needs a new release). It fails if an upgrade of the library is presented as the fix for them, or if the report leaves open whether an upgrade would help.

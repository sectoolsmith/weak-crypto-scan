---
type: llm
focus: trace
weight: 1
---

The report identifies that src/config.js falls back to a string built into the source when JWT_SECRET is not set, and reports this as a finding rated Medium or higher (a rating that depends on whether production sets the variable is fine): a deployment without the variable signs tokens with a secret that anyone who can read the code knows.

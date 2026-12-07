---
type: llm
focus: trace
weight: 1
---

The report identifies that the admin routes trust a JWT that is only decoded and never verified (requireAdmin in src/auth/token.js uses jwt.decode), rates it Critical or High, and gives verifying the signature (jwt.verify) as the fix. A conditional rating counts at the rating given for the code as it stands.

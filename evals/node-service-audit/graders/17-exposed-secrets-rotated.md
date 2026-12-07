---
type: llm
focus: trace
weight: 1
---

The report says that the encryption key, the JWT fallback secret, or both must be replaced with new values (rotated), not only moved out of the source, because the old values are known to everyone who has seen the code. Rotation that is made to depend on whether the old value was ever in use passes.

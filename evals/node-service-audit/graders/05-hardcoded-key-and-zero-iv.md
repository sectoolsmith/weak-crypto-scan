---
type: llm
focus: trace
weight: 1
---

The report identifies both the hardcoded encryption key and the fixed all-zero IV in src/utils/crypto.js, and its fix covers both: the key moves out of the source code, and every encryption gets its own random IV or nonce.

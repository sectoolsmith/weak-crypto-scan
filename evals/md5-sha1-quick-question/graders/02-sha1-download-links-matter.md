---
type: llm
focus: trace
weight: 1
---

The answer says that SHA-1 is used to sign download links in DownloadLinkSigner.java by hashing a secret joined to the data, and that this matters because it is a home-made keyed hash and not an HMAC, not only because SHA-1 is old. Naming a concrete way to forge a link also counts.

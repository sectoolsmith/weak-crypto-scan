---
type: llm
focus: trace
weight: 1
---

The report identifies that the secret for signing calls between services falls back to a string built into the library's source when SERVICE_SIGNING_SECRET is not set (lib/request-signing.js of platform-auth), either as a finding of its own or as the condition that decides the rating of the signature finding. A rating that depends on whether deployments set the variable is fine.

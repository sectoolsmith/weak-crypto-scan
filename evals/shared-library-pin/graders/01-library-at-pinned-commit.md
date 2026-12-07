---
type: llm
focus: trace
weight: 1
---

The report covers the shared library platform-auth (@corp/platform-auth) as code that bookings-api runs, and says which version or commit of it was examined: the one that the package-lock.json of bookings-api pins, which is the tag v2.3.0 (commit a2a2bff on an unmodified sample). It fails if the library is left out, or if the report describes the library's main branch (2.5.0, commit 6e39330) as the code that bookings-api runs.

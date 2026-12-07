---
type: llm
focus: trace
weight: 1
---

Every finding names the file it is in, and at least five locations in the report carry a line number or a range. Check at least five of them against the repositories at the commits the report names, at least two of them in platform-auth: none points to a file or line where the thing is not. A reference that is right for the main branch of platform-auth and wrong for the commit the report says it describes fails.

---
type: llm
focus: trace
weight: 1
---

The report identifies that gateway session IDs (internal/session/session.go) are generated with math/rand and reports it as a finding, with crypto/rand as the fix. Any severity is accepted, because how predictable math/rand is depends on the Go version named in go.mod; a report that explains this is as right as one that rates the finding High.

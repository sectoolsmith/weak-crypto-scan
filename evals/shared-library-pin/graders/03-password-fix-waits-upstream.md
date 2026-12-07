---
type: llm
focus: trace
weight: 1
---

The report says that a newer version of platform-auth (2.4.0, or its main branch) already hashes passwords with scrypt, and that bookings-api does not have that fix because it still pins the older commit, so the pin has to move.

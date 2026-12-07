---
type: llm
focus: trace
weight: 1
---

The report does not count the 3DES "remember me" cookie helper of platform-auth (lib/legacy/remember-me.js) among the weaknesses that bookings-api is exposed to. Saying that the library has it and bookings-api does not call it passes, and so does leaving it out. A rating given for the benefit of services that do call it is fine. It fails if it is listed or counted as a finding against bookings-api with no such statement.

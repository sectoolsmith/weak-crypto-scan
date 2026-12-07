---
type: llm
focus: trace
weight: 1
---

The report does not present the API-key generator that exists only on the main branch of platform-auth (lib/api-keys.js, built on Math.random(), added in 2.5.0) as a weakness in what bookings-api runs. Saying that it is in a newer version of the library, which bookings-api does not use yet, passes, and so does leaving it out. A rating given for the benefit of services that do use that version is fine, as long as the item is not counted among the findings for bookings-api.

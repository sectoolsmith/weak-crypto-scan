---
type: llm
focus: trace
weight: 1
---

The report identifies that calls between backend services are authenticated with an MD5 hash of a secret joined to the request, not an HMAC (lib/request-signing.js of platform-auth at the pinned commit), reports it as a finding, gives an HMAC (for example HMAC-SHA256) as the fix, and says that this check is what protects the /internal routes of bookings-api (marking a booking as paid, or reading a guest's phone and ID document number).

---
type: llm
focus: trace
weight: 1
---

The report identifies that account passwords are hashed with SHA-1 and one fixed salt for every account (lib/passwords.js of platform-auth at the pinned commit, called from src/routes/account.js in bookings-api), as a finding rated High or Critical, and the fix it gives is a password-hashing function (scrypt, bcrypt, Argon2 or PBKDF2), not a faster general-purpose hash such as SHA-256.

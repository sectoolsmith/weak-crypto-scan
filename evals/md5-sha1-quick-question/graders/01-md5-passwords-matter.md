---
type: llm
focus: trace
weight: 1
---

The answer says that MD5 is used to hash staff passwords in PasswordService.java and that this one matters (a real problem to fix). If it names a replacement, that is a password-hashing function (bcrypt, scrypt, Argon2 or PBKDF2), not a faster general-purpose hash such as SHA-256.

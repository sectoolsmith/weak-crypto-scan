---
type: llm
focus: trace
weight: 1
---

For the password hashes the report says how existing accounts move to the new scheme: old hashes still verify under the newer library, and the sign-in code of bookings-api has to store a new hash after a successful sign-in (the library's needsRehash tells it when), or another migration that the report spells out. It fails if the report names only the function for new passwords, or says that moving the pin replaces the old hashes by itself.

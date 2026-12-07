# Changelog

## 2.5.0

- `apiKeys` for partner integrations: `generate()` and `fingerprint(key)`.

## 2.4.0

- `passwords.hash` uses scrypt with a random salt per password. Hashes written by earlier versions still verify.
  `passwords.needsRehash(stored)` tells a service when to store a new hash after a successful sign-in.

## 2.3.0

- `internalClient.post` sends an `x-request-id` header.

## 2.2.0

- `middleware.requireService` for routes that only other services may call.

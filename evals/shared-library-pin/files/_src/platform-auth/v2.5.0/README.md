# platform-auth

Sign-in, session and service-to-service helpers shared by the backend services. Maintained by the platform team.

Services add it as a git dependency that points at a release tag:

    "@corp/platform-auth": "git+ssh://git@git.corp.example/platform/platform-auth.git#<tag>"

| Export | What it is for |
|---|---|
| `passwords` | hashing and checking account passwords |
| `sessions` | session tokens for signed-in customers |
| `middleware` | `requireSession` for customer routes, `requireService` for routes that only other services may call |
| `internalClient` | signed calls from one backend service to another |
| `rememberMe` | the "remember me" cookie of the old booking site |
| `apiKeys` | keys for partner integrations |

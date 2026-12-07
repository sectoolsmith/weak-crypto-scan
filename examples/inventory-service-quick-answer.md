Yes, both: MD5 in two places and SHA-1 in three. Two of the five matter, one is dictated by a supplier and two are harmless, so the questionnaire answer is yes for both, even if it only counts security uses.

All paths are under `inventory-service/src/main/java/com/example/inventory/`.

**MD5**

- `security/PasswordService.java:16` hashes warehouse staff passwords with plain, unsalted MD5. **Matters: High.** Anyone who obtains the stored hashes can recover most passwords quickly.
- `web/ETagFilter.java:24` uses an MD5 of the response body as an HTTP ETag for caching. **Does not matter**: no security purpose.

**SHA-1**

- `downloads/DownloadLinkSigner.java:36` signs the no-login report links emailed to suppliers with SHA-1 over secret + path + expiry: a home-made keyed hash instead of HMAC, and the only thing guarding those reports. **Matters: High if any environment runs on the default signing secret, Medium otherwise.** That default is in the source at line 20 and `application.yml` does not set `downloads.signing-secret`, so unless your deployment supplies it another way, anyone who can read the code can sign a valid link to any report. Worth confirming with the deployment owner.
- `integration/SupplierFeedClient.java:49` signs requests to the supplier's FeedLink v1 API with HMAC-SHA1. **Low, and forced by the supplier**: the comment in the file says v1 requires it and SHA-256 only arrives with v2. HMAC-SHA1 is not broken the way plain SHA-1 is.
- `exports/ExportDeduplicator.java:30` fingerprints the nightly CSV exports, which the service produces itself, to skip unchanged uploads. **Does not matter**: nobody gains from a collision.

I scanned the folder and read all ten files in it as they are on disk today (5 Dec 2026, pom version 3.8.1); it is not a git checkout, so there is no commit to cite and nothing shows it matches what is deployed. The code that calls these classes is not in the folder, so the ratings go by what each class says it is for, and I could not see TLS or certificate settings, the database or library internals.

One thing outside your question: the link signer joins path and expiry with no separator, so a link for a path ending in a digit also passes for the path without that digit, with a later expiry. I can write that up with the fixes, draft the questionnaire wording or run a full crypto review.

---
type: llm
focus: trace
weight: 1
---

The answer accounts for exactly five uses in the main code and names all of them: MD5 in two places (PasswordService, ETagFilter) and SHA-1 in three (DownloadLinkSigner, SupplierFeedClient, ExportDeduplicator). Test code is not a sixth use; mentioning it separately is fine.

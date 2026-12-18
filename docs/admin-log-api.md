# Reserved administrator log API (v1, no UI)
The local HTTP gateway remains loopback-only. No administrator page is served.
All endpoints below accept POST JSON and require Authorization: Bearer <administrator token>.
Account cookies, owner token and agent tokens cannot access these endpoints.
Do not embed the administrator token, database URL, or password in browser HTML.
A future remote admin UI should use a dedicated authenticated HTTPS backend,
short-lived server-side sessions, and a separate audit reader credential.

| Endpoint | Request | Response output |
|---|---|---|
| /admin/v1/log-page | limit (1–500), before, through, run, filters, stats | events, next_cursor, through, summary |
| /admin/v1/log-integrity | limit (1–500), after (default 0), through | checked, issues, valid, next_cursor, through, scope, assurance |
| /admin/v1/cloud-log-page | limit (1–500), before, through, actor, run | events, next_cursor, through, summary (null), source |
| /admin/v1/audit | legacy ROOT/FATHER/CHILD CLI request | bounded compatibility result |

Responses use the same canonical event schema as the user log. Admin projection
includes masks 2 and 3 only, with non-visible parent links redacted. Pass the first
page's through back with each cursor. Local pages use descending cursors; integrity
pages use ascending cursors. A privileged caller can inspect only admin projection
through this interface, not local-only event content.

Cloud adapter uses CLUSTER_NEON_AUDIT_URL (a dedicated login granted the
cluster_audit_reader NOLOGIN role from migration 002, sslmode=verify-full).
It is explicitly optional; unavailable configuration returns
503 CLOUD_UNAVAILABLE. No new cloud migration is required.
Cloud pagination uses an ingestion sequence high-water mark; concurrent transactions
that commit out of sequence can become visible during paging. It is not an export
transaction snapshot. Cloud filters are exact actor and run identifiers.
The local integrity endpoint checks stored event digests, template hashes,
metadata consistency and parent ordering. It does not certify a signed immutable
ledger, completeness after wholesale deletion, or historical integrity prior to migration.

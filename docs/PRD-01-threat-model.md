# Cluster New-O — P0 threat model and release gate (PRD-01)

Status: implemented threat-model document; **not** evidence that PRD-01 or the remaining PRD items have passed acceptance. This document follows the supplied `Cluster_New_o_待完善PRD` v0.2.0 requirements.

## Trust boundaries

| Actor | Trust | Allowed | Explicitly prohibited |
|---|---|---|---|
| Local Owner | Trusted human on the device | Explicit mount and permission approval | Assume host process isolation without OS sandbox |
| AI Agent | Untrusted | Scoped ROOT/FATHER/CHILD operations after authorization | Raw shell, Owner/Admin token, secret storage, unapproved X |
| Local Gateway | Loopback-only process | Enforce account/device/session/mount/RWXD checks | Bind public interfaces or accept foreign Host/Origin |
| GitHub Pages | Public static client | Show health and capability status | Read local files, hold credentials, call loopback API from public origin |
| Cloudflare Worker | Public network | Bootstrap health/capability only (current) | Claim cloud login/Neon readiness or expose local gateway |
| Neon | Remote datastore (not yet verified) | Authorized metadata/audit sync once provisioned | Store local OS tokens, arbitrary filesystem paths or unapproved file content |
| Admin | Separate privilege | Audited log APIs with separate admin bearer token | Agent/Owner impersonation of Admin |

## Threats and required negative tests

1. **Token theft / confused deputy**: verify Owner/Admin tokens never appear in public API, logs, browser localStorage or Agent output; ordinary Agent must not use admin routes.
2. **DNS rebinding / cross-origin requests**: reject unexpected Host and foreign Origin for state-changing requests. Public Pages cannot call the local Gateway. GET health must not disclose credentials.
3. **Path traversal / symlink / junction / TOCTOU**: refuse operations outside approved mounts; reject unsupported filesystem operations rather than claim sandbox protection. File identity must be rechecked before commit.
4. **Permission changes mid-task**: validate account, device, mount, RWXD and approval/revocation versions at final commit; never trust stale permission snapshots.
5. **Crash/retry duplicate effects**: use durable task IDs, idempotency keys, outbox ACK and UNKNOWN reconciliation; never mark an ambiguous remote commit as succeeded.
6. **Audit manipulation**: verify sequence and hash chain; treat local-admin control of signing keys as a trust limitation, not tamper-proofing.
7. **Data exfiltration**: default deny raw content, secrets and physical paths in cloud synchronization; separate audit visibility masks.
8. **Resource exhaustion**: bounded body, pagination, queue, file streaming, rate limits and timeout; exercise concurrent agent and million-event tests.

## Release blockers

- PRD-02: Windows OS sandbox has not been demonstrated; do **not** enable arbitrary X.
- PRD-03/04: mount traversal and authorization race acceptance requires OS-specific negative tests.
- PRD-05/06: no actual Neon TLS/least-privilege role, ACK-loss and restart test is recorded.
- PRD-07: Admin API must be audited with independent role tests; UI is deliberately out of scope.
- PRD-18: PSChat Windows real-device acceptance has not been recorded.
- PRD-20: Do not merge or tag v0.2.0 until P0 passes and P1 is completed or explicitly deferred by owner.

## Evidence policy

For each of 20 PRD tasks record: source commit, CI run, test command, platform, positive/negative assertions, result, performance numbers where required, migration/rollback notes, and independent acceptance. A successful syntax check or scaffold is not an acceptance test. Progress percentage = accepted tasks / 20, not commit count.

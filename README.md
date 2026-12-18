# Cluster New-o — v0.1.4.post1 development milestone

A local-first implementation of the supplied Cluster Architecture PRD and LOG V1.27 prototype. This is **trusted-local development only**; do not expose it to an untrusted agent or the public network. Windows OS-level isolation and hostile concurrent filesystem mutation protection are not yet verified. Arbitrary execution is disabled.

## Run from the repository (Python 3.10+)

```powershell
python -m cluster.service --trusted-local --port 8000
```

Open http://127.0.0.1:8000 for the V13 login screen. To administer trusted-local mounts, open http://127.0.0.1:8000/owner and use Connect with the Owner token shown in the local terminal. Do not transmit the Owner or Admin token to AI agents. In an independent authorized Agent terminal, set only the Agent token:

```powershell
$env:CLUSTER_TOKEN = '<agent token>'
python -m cluster read permission 'work:/test.txt'
python -m cluster read file 'work:/test.txt'
```

Optional editable CLI install: `python -m pip install -e .`, then `cluster read ...`. Run service from source. Service tokens can be supplied in environment variables CLUSTER_OWNER_TOKEN, CLUSTER_AGENT_TOKEN, CLUSTER_ADMIN_TOKEN; otherwise random per service start. No production secure credential provisioning yet.

## Account workflow

Register, sign in, or continue as a guest from the supplied V13 login page (visual version v0.0.1). Passwords use salted scrypt, random session and visitor secrets are stored only as hashes, and browser cookies are HttpOnly and SameSite=Strict on loopback HTTP. Same-origin POST is required. New sessions expire after 30 days (existing sessions retain their original expiry); valid browser sessions resume after reload or service restart. A guest's opaque cookie supports reuse after logout for seven days; active session use refreshes the idle lifetime at most once per hour. Expiration sweeps at startup and on account requests; it revokes sessions, releases the visitor credential and account mount/policy references and retains audit records. Guest logout does not remove the reuse credential. An expired visitor is never reassigned to another browser.

The registered/guest workspace shows its own local events, mounted aliases and inherited account-specific permission tree. The local operator explicitly grants an already-mounted directory; the account cannot mount arbitrary filesystem paths. Account-specific policy changes do not change legacy Agent policy. From the workspace Agent button, issue a 24-hour scoped token and give it to the Agent via CLUSTER_TOKEN. The server validates the token/account/grant on every request and applies inherited account RWXD. The account can revoke credentials and approve exact request digests; agents cannot manage grants or permissions or approve themselves. Native X remains unavailable.

From a trusted local Owner terminal, first create a mount, then grant it to the account ID shown on the account label (hover for ID):

```text
cluster write mount work --path "C:\test-work"
cluster write mount work --account account:ACCOUNT_ID
cluster delete mount work --account account:ACCOUNT_ID --confirm
```

The grant is persistent across logout and process restart. Unmounting the physical directory revokes all account references; expired guests lose references and policies, not original files. The local Owner view retains legacy Owner/Agent logs and Admin audits remain restricted to the separate Admin API.

## Source layout

- `cluster/MainCore/runtime.py`: registry and trusted file-operation dispatcher.
- `cluster/Linker/L01_UI/accounts.py`: account request boundary.
- `cluster/Linker/L02_Agent/cli.py`: tree command parser and gateway client.
- `cluster/Linker/L05_Log/queries.py`: isolated projection queries.
- `cluster/Plugin/P02_Permission/Task/masks.py`: permission bit decisions.
- `cluster/Plugin/P03_Mount/Task/paths.py`: virtual path validation.
- `cluster/Plugin/P06_SessionTask/Task/`: account credentials, persistence and expiration.
- `cluster/Plugin/P07_UnifiedLog/Task/events.py`: canonical event chain.
- `ui/`: original login, LOG and logo HTML.

The remaining permission/operation code is still in MainCore; unimplemented Linkers/Plugins are not represented by empty placeholders. Existing imports and CLI entrypoints are maintained by compatibility modules.

## Owner workflow

Connect using Owner token, mount a directory with a unique alias, then use the original permission tree UI to set inherited mask / SAVE / CASCADE. CLI example:

```text
cluster write mount work --path "C:\\test-work"
cluster write permission work:/ --mask 12 --expected-version 2
cluster read permission work:/test.txt
```

Mask 12 = RA + WA. Read returns base64 bytes and a SHA-256 content version. Overwrite/delete require this exact version. Create requires --create and both parent and target effective W. Write input via stdin. Delete quarantines a single file beside the original using a reserved prefix; restoration and protected quarantine storage are pending. Q operations return approval ID; Owner can approve through the UI or `cluster write approval ID --approve true`. Retry with identical payload and operation ID. The approval expires after ten minutes; legacy role supports one Agent identity; workspace accounts issue separate scoped 24-hour credentials.

## Logs

SQLite WAL with one lossless event occurrence per event ID and a content-addressed dictionary of stable event template fields. Both local and admin views reconstruct the same canonical envelope, with visibility enforced before retrieval. The old projection tables migrate transactionally at startup; existing events are preserved, and conflicting duplicate event IDs abort migration. Existing SQLite free pages may remain allocated (an offline backup and VACUUM can reclaim them).

Log UI loads 25 events at a time, with cursor pagination and server filtering. Chain details load only when expanded (up to 1000 events in the UI); statistics and JSONL export use a consistent full-history filter snapshot, fetching export data in batches. The compatibility CLI retains the last-5000 window. Admin uses the separate Admin token and endpoint. No administrator UI is served; the separate Admin token authorizes the reserved API described in docs/admin-log-api.md. Remote synchronization is explicitly opt-in.

## Neon bootstrap

`db/neon/001_initial.sql` defines account metadata, devices, session digests, device-scoped mount references, permissions, event templates, admin-only occurrences and receipt records. The schema is idempotent and revokes PUBLIC access. Migration 002 adds per-device metadata state and NOLOGIN roles for audit read and sync write. It contains **no actual user data, credentials or local paths**. SQLite remains authoritative. Configure a dedicated login with membership in cluster_sync_writer on Neon; do not use the database owner for routine sync. The cloud stores no password hashes, raw tokens, local paths, or local-only logs. Metadata includes account display name and mount aliases; policy keys are device-keyed HMACs, not paths. Automatic cross-device authentication and restoration are not enabled.

Apply through Neon SQL Editor to a dedicated project, or use the optional operator command from the repo root:

```powershell
python -m pip install ".[neon]"
# Set CLUSTER_NEON_DATABASE_URL locally through a trusted secret channel, sslmode=verify-full.
python -m cluster.Plugin.P08_CloudStorage.Task.bootstrap
```

Do not store the URL or password in Git, HTML, logs, or chat. Do not automatically sync local filesystem contents. After schema setup, opt in to outbound synchronization with:

```powershell
python -m cluster.Plugin.P08_CloudStorage.Task.sync --watch --interval 30
```

Batches contain up to 100 admin events and 100 changed device snapshots. Cloud commits and receipts precede local ACK; a disconnect before ACK resends the same immutable IDs and revision, without duplicate writes. A separate OS lock prevents competing sync workers; watch mode persists exponential retry backoff (up to 15 minutes) and last success/failure timestamps. Run one gateway and one worker per state directory. Existing device credentials and database URL never appear in logs. This is outbound metadata/audit backup, not a bidirectional cross-device login service.

## Verification

```text
python -m unittest discover -s tests -v
```

CI definition covers Windows and Ubuntu. Tests cover 256 permission masks, actual reads/writes/create/delete, Q approval, inheritance/cascade, traversal/hard links, disabled X, projections, guided errors, uncertain operation recovery, HTTP CLI integration, identity isolation, and visitor expiry/reuse. Do not claim Windows acceptance before CI confirms.

## Deliberate limitations

Python standard library for this milestone (C++20 production engine not implemented). Single service process, local role-token authentication and serialized operations; no separate OS security principal, arbitrary process execution, native handle-relative Windows traversal protection, raw-shell bypass prevention, or live cloud synchronization verification. Do not treat token roles as isolation from programs running under the same OS user. Trusted workspaces must not be concurrently modified by untrusted processes. Search restricted to one directory, 500 entries; file input limited to 8 MiB. Folder creation/deletion, file-root mounts, session/approval lists, durable full recovery and restoration, event chain DAG, log retention/compression, production package, idle expiration scheduling, distributed login rate limiting, cross-device authentication/restoration, live configured cloud worker integration, crash-atomic authentication audit and full UI regression remain open. The prototype charts use actual loaded records, not synthetic sample data.

PRD-01/03/06/08/09/11/12/13/16/17/18 have initial implementation portions; none are declared fully accepted against the complete PRD. See docs/architecture-v1.0.md for the supplied target contract.

### v0.1.4 hardening
Gateway OS lock prevents a second service using the same state. Scoped credentials are revalidated before command replay; expired visitor approvals are revoked. Login failure throttling persists across restart (8 failures per normalized account or 60 global per five-minute window). Paths reject ambiguous Windows names and tilde aliases conservatively. Creation stages bytes then publishes with atomic no-clobber hardlink on supported filesystems. Writes/deletes recheck identity/content; POSIX directory updates are fsynced. Journal reconciliation marks interrupted commits DONE only when matching published inode and content can be established; otherwise UNKNOWN without replay. Crash between publication and staging-link cleanup can remain UNKNOWN. External concurrent mutation, mount replacement races, native Windows handle security, and power-loss guarantees on Windows remain unverified. Arbitrary execution remains disabled.
 
All write/delete/exec command chains now use dual visibility; admin queries themselves produce admin-only audit records. Content digests and a bounded integrity API detect local consistency mismatches; migration baselines existing records. These hashes are not signatures and cannot prove resistance to privileged DB edits or wholesale deletions. The optional read-only Neon adapter uses a separate server-side credential and the existing reader role. Live TLS connectivity has not been tested with configured credentials.

### v0.1.4.post1 Windows HTTP hotfix
Bounded POST bodies are consumed before authorization rejection to avoid TCP resets with unread request data. This is a patch release, not completion of the planned Security Core PRD.

### Local file console and Neon preflight

In the loopback `/owner` screen, connect with the local Owner token and open
**Permissions → Local files**. Enter a granted mount alias and virtual path
(`work:/example.txt`). Select a payload to create without overwriting; read
before replacing or quarantining so the gateway can check the exact SHA-256
version. An external edit produces a conflict: read again before deciding what
to replace. Downloads use the last verified read. The file editor is not a
cloud or Agent API, and arbitrary execution remains disabled.

The signed-in local account's **Local devices** panel lists its own device IDs
and revokes a selected device and its pending approvals. This does not pair an
independent computer with a cloud account. The cloud health endpoint reports
bootstrap liveness, not Neon or cloud-login readiness.

After applying migrations with the operator account, use the dedicated sync
credential in the trusted execution environment for a read-only catalog check:

```text
python -m cluster.Plugin.P08_CloudStorage.Task.preflight
```

This checks TLS connectivity, required tables and the sync role's effective
grants on the Cluster schema. It executes no application-row queries or writes,
does not exercise an audit upload, and does not confirm multi-device sync.
The normal sync tool still requires explicit opt-in. Do not paste Neon
credentials into chat, PRs, GitHub Pages or logs.

Run the local gateway/browser regression with
`python tests/browser/owner_files.py` after installing Playwright and Chromium.
It uses a temporary mounted directory, tests exact content and stale versions,
quarantine confirmation, local audit rendering, and revoked device credentials.

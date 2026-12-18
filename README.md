# Cluster New-o — v0.1.1 development milestone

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

Register, sign in, or continue as a guest from the supplied V13 login page (visual version v0.0.1). Passwords use salted scrypt, random session and visitor secrets are stored only as hashes, and browser cookies are HttpOnly and SameSite=Strict on loopback HTTP. Same-origin POST is required. Sessions expire after 24 hours; a guest's opaque persistent cookie allows re-entry for seven days after the last successful guest entry. Expiration sweeps at startup and on account requests; it revokes sessions, releases the visitor credential and retains audit records. Guest logout does not remove the reuse credential. An expired visitor is never reassigned to another browser.

The registered/guest workspace shows only its own local authentication events. It is not an Owner or Agent credential and cannot mount or read files through the legacy command API. Per-account mount ownership and per-account agent token issuance are future work. The local Owner view retains legacy Owner/Agent logs, and Admin audits remain restricted to the separate Admin API. Authentication errors contain guided codes and, for audited attempts, matching event and chain IDs. No raw credentials are logged.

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

Mask 12 = RA + WA. Read returns base64 bytes and a SHA-256 content version. Overwrite/delete require this exact version. Create requires --create and parent W. Write input via stdin. Delete quarantines a single file beside the original using a reserved prefix; restoration and protected quarantine storage are pending. Q operations return approval ID; Owner can approve through the UI or `cluster write approval ID --approve true`. Retry with identical payload and operation ID. The approval expires after ten minutes; service supports one Agent role, not multi-tenant agent identities.

## Logs

SQLite WAL, canonical shared event envelope, local and admin projection tables. Admin-only events are excluded from the Owner endpoint; Admin token can use `CLUSTER_ROLE=admin` and `cluster read log ALL`. Same stored bytes for both destinations on LA. Admin store currently resides **on the same local trusted service**, not a deployed remote audit service or tamper-resistant backend. Query window: most recent 5000 records. UI currently refreshes this bounded window, not production server-side aggregation/paging. The original logo reference is preserved separately and the supplied V13 login logo is integrated.

## Verification

```text
python -m unittest discover -s tests -v
```

CI definition covers Windows and Ubuntu. Tests cover 256 permission masks, actual reads/writes/create/delete, Q approval, inheritance/cascade, traversal/hard links, disabled X, projections, guided errors, uncertain operation recovery, HTTP CLI integration, identity isolation, and visitor expiry/reuse. Do not claim Windows acceptance before CI confirms.

## Deliberate limitations

Python standard library for this milestone (C++20 production engine not implemented). Single service process, local role-token authentication and serialized operations; no separate OS security principal, arbitrary process execution, native handle-relative Windows traversal protection, raw-shell bypass prevention, or remote audit synchronization. Do not treat token roles as isolation from programs running under the same OS user. Trusted workspaces must not be concurrently modified by untrusted processes. Search restricted to one directory, 500 entries; file input limited to 8 MiB. Folder creation/deletion, file-root mounts, session/approval lists, durable full recovery and restoration, event chain DAG, log retention/compression, production package, idle expiration scheduling, login rate limiting, account-scoped mounts/agent sessions, crash-atomic authentication audit and full UI regression remain open. The prototype charts use actual loaded records, not synthetic sample data.

PRD-01/03/06/08/09/11/12/13/16/17/18 have initial implementation portions; none are declared fully accepted against the complete PRD. See docs/architecture-v1.0.md for the supplied target contract.

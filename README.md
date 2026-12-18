# Cluster New-o — v0.1.0 development milestone

A local-first implementation of the supplied Cluster Architecture PRD and LOG V1.27 prototype. This is **trusted-local development only**; do not expose it to an untrusted agent or the public network. Windows OS-level isolation and hostile concurrent filesystem mutation protection are not yet verified. Arbitrary execution is disabled.

## Run from the repository (Python 3.10+)

```powershell
python -m cluster.service --trusted-local --port 8000
```

Open http://127.0.0.1:8000 and use Connect with the Owner token shown in the local terminal. Do not transmit the Owner or Admin token to AI agents. In an independent authorized Agent terminal, set only the Agent token:

```powershell
$env:CLUSTER_TOKEN = '<agent token>'
python -m cluster read permission 'work:/test.txt'
python -m cluster read file 'work:/test.txt'
```

Optional editable CLI install: `python -m pip install -e .`, then `cluster read ...`. Run service from source. Service tokens can be supplied in environment variables CLUSTER_OWNER_TOKEN, CLUSTER_AGENT_TOKEN, CLUSTER_ADMIN_TOKEN; otherwise random per service start. No production secure credential provisioning yet.

## Owner workflow

Connect using Owner token, mount a directory with a unique alias, then use the original permission tree UI to set inherited mask / SAVE / CASCADE. CLI example:

```text
cluster write mount work --path "C:\\test-work"
cluster write permission work:/ --mask 12 --expected-version 2
cluster read permission work:/test.txt
```

Mask 12 = RA + WA. Read returns base64 bytes and a SHA-256 content version. Overwrite/delete require this exact version. Create requires --create and parent W. Write input via stdin. Delete quarantines a single file beside the original using a reserved prefix; restoration and protected quarantine storage are pending. Q operations return approval ID; Owner can approve through the UI or `cluster write approval ID --approve true`. Retry with identical payload and operation ID. The approval expires after ten minutes; service supports one Agent role, not multi-tenant agent identities.

## Logs

SQLite WAL, canonical shared event envelope, local and admin projection tables. Admin-only events are excluded from the Owner endpoint; Admin token can use `CLUSTER_ROLE=admin` and `cluster read log ALL`. Same stored bytes for both destinations on LA. Admin store currently resides **on the same local trusted service**, not a deployed remote audit service or tamper-resistant backend. Query window: most recent 5000 records. UI currently refreshes this bounded window, not production server-side aggregation/paging. The original logo reference is preserved separately; production integration is pending.

## Verification

```text
python -m unittest discover -s tests -v
```

CI definition covers Windows and Ubuntu. Tests cover 256 permission masks, actual reads/writes/create/delete, Q approval, inheritance/cascade, traversal/hard links, disabled X, projections, guided errors, uncertain operation recovery, and HTTP CLI integration. Do not claim Windows acceptance before CI confirms.

## Deliberate limitations

Python standard library for this milestone (C++20 production engine not implemented). Single service process, local role-token authentication and serialized operations; no separate OS security principal, arbitrary process execution, native handle-relative Windows traversal protection, raw-shell bypass prevention, or remote audit synchronization. Do not treat token roles as isolation from programs running under the same OS user. Trusted workspaces must not be concurrently modified by untrusted processes. Search restricted to one directory, 500 entries; file input limited to 8 MiB. Folder creation/deletion, file-root mounts, session/approval lists, durable full recovery and restoration, event chain DAG, log retention/compression, production package and full UI regression remain open. The prototype charts use actual loaded records, not synthetic sample data.

PRD-01/03/06/08/09/11/12/13/16/17/18 have initial implementation portions; none are declared fully accepted against the complete PRD. See docs/architecture-v1.0.md for the supplied target contract.

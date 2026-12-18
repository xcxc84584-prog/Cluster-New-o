# Cluster New-O: Web/Local/Cloud integration contract

## Current implementation boundaries

- GitHub Pages (web/): public static UI, no secrets and no direct access to local files.
- Cloudflare Worker (worker/): public bootstrap GET /health and GET /api/v1/capabilities. Cloud authentication, database access and cloud file APIs are NOT enabled.
- Local Gateway (cluster/service.py): loopback-only 127.0.0.1:8000, same-origin browser login, Owner/Agent/Admin role tokens and SQLite authority. It intentionally rejects cross-origin browser requests from Pages.
- Neon (db/neon/): schema and optional outbound metadata/audit sync, not a live multi-device account backend.

## Required production architecture before cloud login can be enabled

1. Define an actual authentication provider and configure OAuth redirect URI and allowed origins. Never expose client secrets to Pages.
2. Add server-side session storage, CSRF defense, expiry/revocation, rate limiting and secure HttpOnly cookie transport.
3. Implement tenant-scoped database authorization and migrations with dedicated least-privilege database credentials; validate real connectivity and audit writes before reporting ready.
4. Keep local filesystem access behind the trusted local Gateway; use an explicit user-authorized pairing protocol with origin binding, device identity, narrow scoped capabilities and per-operation approval. Never proxy Owner/Admin tokens into public JS or Worker.
5. Preserve local-first authority: mount state, permission changes and RWXD checks happen on the trusted device. A cloud service may store approved metadata only.
6. Add end-to-end browser and Windows/Ubuntu tests, recovery tests and security review before release.

## Verification

- `node --test worker/test/health.test.mjs`
- `node --check web/console.js`
- `python -m unittest discover -s tests -v`
- GitHub Actions PR checks must be green on the *final* PR head SHA before merging.
- The Pages URL is not evidence of cloud auth or local Gateway connectivity.
- A local service's lack of CORS exposure is intentional. Open `http://127.0.0.1:8000/` from the same device instead.

## Release gate

Do not mark full functionality or cloud account readiness complete until the above integration is implemented and independently verified. The capability endpoint must reflect actual state, not deployment intent.

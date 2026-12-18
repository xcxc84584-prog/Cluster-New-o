# Public deployment bootstrap

The GitHub Pages artifact is exclusively `web/`. It is a launch page linking to the
trusted-local UI and the cloud status endpoint, not a remote account workspace.
The original UI and HTTP gateway behavior are unchanged.

- GitHub Pages: Settings → Pages → GitHub Actions. The Pages workflow publishes
  `web/` on main changes.
- Cloudflare: GitHub Actions workflow `.github/workflows/worker.yml` runs the
  Worker tests, deploys only `cluster-new-o-api` from main, and checks the public
  health endpoint, CORS, and rejection of the disabled login route. It uses
  repository Secrets `CLOUDFLARE_API_TOKEN` (individual Worker Editor only) and
  `CLOUDFLARE_ACCOUNT_ID`. No deploy credentials are given to PR jobs. Do not
  enable Cloudflare Builds with the old Cluster Note token. The Worker config
  preserves dashboard variables. Collaborators with workflow write access must
  be trusted; rotate the deployment token when necessary.
- Production variables: `APP_ENV=production`, `ALLOWED_ORIGIN=https://xcxc84584-prog.github.io`.
- Tests: `node --test worker/test/health.test.mjs`. Live smoke test: GET /health.
  This endpoint reports bootstrap status, not database connectivity.
- Do not expose the Python gateway to the Internet. It remains trusted-local only.
- Neon credentials are not required for this bootstrap. For future admin audit reads,
  configure a dedicated read-only login credential as a Worker Secret
  (`AUDIT_DATABASE_URL`), not the Neon owner URL. Separate account/sync credentials,
  server-side administrator authentication, rate limiting, database role validation,
  and end-to-end testing must precede enabling any sensitive routes.
- GitHub Pages paths are not distinct CORS origins. CORS is not authentication.

## Cloud V13 account staging (off by default)

The public Pages console never accepts passwords. When the separate Worker
reports both database and cloud authentication ready, its Cloud V13 button
opens the Worker's same-origin `/signin`. That route is generated from the
existing V13 design. Cloud identities are distinct from local V13 accounts.
The guest link still opens the loopback page; no local account, cookie, role
token, files or mount state is imported. The cloud workspace only shows the
verified session and allows sign-out; it does not claim file or sync access.

1. On an isolated staging Neon project intended for Cluster New-O, run
   `db/cloud-auth/001_v13.sql` as its migration operator. This is separate from
   `db/neon` (local outbound audit/metadata). Do not add it to the local sync bootstrap.
2. Create a dedicated login role with membership only in `cluster_v13_worker`.
   Never use the database owner, sync writer or audit reader credentials.
   Store the connection URL and a random 32-byte hex pepper under the Worker
   secrets `CLOUD_V13_DATABASE_URL` and `CLOUD_V13_PEPPER`. Never put secrets
   in the repository, Pages or chat. A pepper replacement invalidates existing
   password verifiers; retain it in a secure backup and do not rotate it as a
   routine deploy operation without a password reset process.
3. Set `CLOUD_V13_ORIGIN` to the exact HTTPS origin of this Worker
   (no trailing slash). Enable only in staging first with
   `CLOUD_V13_ENABLED=1`. Public registration independently defaults off;
   `CLOUD_V13_REGISTER=1` explicitly permits it.
4. Before a public launch, set an edge limit for `/api/v1/auth/login` and
   `/api/v1/auth/register`, schedule the catalog's retention queries under the
   migration operator (not the Worker), and test real TLS/session transport,
   password hashing latency, registration, expiry, logout and cross-origin
   rejection. No password-reset or email verification is represented as shipped.
   Do not enable public registration until the operators have accepted that scope.

The Worker computes a keyed prehash before sending only that prehash to
PostgreSQL for bcrypt. The browser stores only the opaque Secure, HttpOnly
session cookie; the database stores the token digest, not its raw value.
The server rotates a caller's previous session on successful sign-in and
revokes it on logout. Login and registration have database-backed rate limits
using keyed account and ingress IP digests. The sensitive routes don't
authorize or relay requests to a device.

Build and validate locally with:

```sh
npm --prefix worker ci --ignore-scripts
python worker/scripts/build-ui.py
npm --prefix worker test
```

Set `V13_TEST_PG_URL` only to a **disposable local PostgreSQL** database to
include the integration test (it applies migrations and creates fixtures).
The Worker CI supplies this disposable PostgreSQL service. Worker dry-run
and local DB evidence do not establish production Neon availability.

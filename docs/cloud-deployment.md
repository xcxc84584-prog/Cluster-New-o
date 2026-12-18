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

// Public cloud bootstrap only. No access to the local gateway or local filesystem.
function response(request, env, status, body) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Vary": "Origin"
  });
  const origin = request.headers.get("Origin");
  if (origin && env.ALLOWED_ORIGIN && origin === env.ALLOWED_ORIGIN) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, OPTIONS");
  }
  return new Response(JSON.stringify(body), {status, headers});
}
export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path !== "/" && path !== "/health") {
      return response(request, env, 404, {status:"ERROR", error:{code:"ROUTE_NOT_FOUND", hint:"Use GET /health. Cloud account and file APIs are not enabled."}});
    }
    if (request.method !== "GET") {
      return response(request, env, 405, {status:"ERROR", error:{code:"METHOD_NOT_ALLOWED", hint:"Use GET /health."}});
    }
    return response(request, env, 200, {status:"OK", service:"cluster-new-o-api", mode:"bootstrap", cloud_auth:false, database_verified:false, local_gateway_exposed:false});
  }
};

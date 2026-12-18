// Public bootstrap API: no access to local files, local gateway, or credentials.
const DEFAULT_ORIGIN = "https://xcxc84584-prog.github.io";
function allowedOrigin(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGIN || DEFAULT_ORIGIN).split(",").map(s=>s.trim());
  return origin && allowed.includes(origin) ? origin : null;
}
function headersFor(request, env) {
  const headers = new Headers({
    "Content-Type":"application/json; charset=utf-8",
    "Cache-Control":"no-store",
    "X-Content-Type-Options":"nosniff",
    "Vary":"Origin",
    "Referrer-Policy":"no-referrer",
    "X-Frame-Options":"DENY",
    "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  });
  const origin = allowedOrigin(request,env);
  if(origin) {
    headers.set("Access-Control-Allow-Origin",origin);
    headers.set("Access-Control-Allow-Methods","GET, OPTIONS");
    headers.set("Access-Control-Allow-Headers","Content-Type");
    headers.set("Access-Control-Max-Age","600");
  }
  return headers;
}
function response(request, env, status, body) {
  return new Response(JSON.stringify(body),{status,headers:headersFor(request,env)});
}
export default {
  async fetch(request,env) {
    const path = new URL(request.url).pathname;
    if(path !== "/" && path !== "/health" && path !== "/api/v1/capabilities") {
      return response(request,env,404,{status:"ERROR",error:{code:"ROUTE_NOT_FOUND",hint:"Cloud account and file APIs are not enabled."}});
    }
    if(request.method === "OPTIONS") {
      if(!allowedOrigin(request,env)) return response(request,env,403,{status:"ERROR",error:{code:"ORIGIN_NOT_ALLOWED"}});
      return new Response(null,{status:204,headers:headersFor(request,env)});
    }
    if(request.method !== "GET") return response(request,env,405,{status:"ERROR",error:{code:"METHOD_NOT_ALLOWED"}});
    if(path === "/api/v1/capabilities") {
      return response(request,env,200,{status:"OK",version:1,features:{
        cloud_auth:{available:false,reason:"NOT_CONFIGURED"},
        cloud_files:{available:false,reason:"NOT_IMPLEMENTED"},
        cloud_logs:{available:false,reason:"NOT_IMPLEMENTED"},
        local_gateway:{available:false,reason:"DEVICE_LOCAL_ONLY"},
        database:{available:false,reason:"NOT_VERIFIED"}
      },local_gateway_exposed:false});
    }
    return response(request,env,200,{status:"OK",service:"cluster-new-o-api",mode:"bootstrap",cloud_auth:false,database_verified:false,local_gateway_exposed:false});
  }
};

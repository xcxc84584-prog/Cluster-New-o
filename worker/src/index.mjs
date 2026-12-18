import {configured, storeFor} from './v13-store.mjs';
import {handleV13, parseSession} from './v13-auth.mjs';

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
const AUTH = new Set(['login','register','session','logout'].map(x=>'/api/v1/auth/'+x));
const CLOUD_HTML = new Map([['/signin','/signin.html'],['/cloud/workspace','/cloud/workspace.html']]);
const STATIC = new Set(['/assets/portal.js','/assets/cloud-workspace.js']);
const originIsCloud = (url,env) => url.origin === env.CLOUD_V13_ORIGIN;

function htmlResponse(asset) {
  return new Response(asset.body,{status:asset.status,headers:{
    'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store',
    'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
    'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  }});
}

export function makeWorker(createStore = storeFor) {
  const isReady = async db => { try { return !!db && await db.ready(); } catch { return false; } };
  return {
    async fetch(request,env) {
      const url = new URL(request.url);
      const path = url.pathname;
      const cloudConfigured = configured(env) && !!env.ASSETS;
      const db = cloudConfigured ? createStore(env) : null;
      const missing = () => response(request,env,404,{status:"ERROR",error:{code:"ROUTE_NOT_FOUND"}});
      if (AUTH.has(path)) {
        if (!db || !originIsCloud(url,env)) return missing();
        // Check the browser origin before opening any database connection.
        if (request.method === 'POST' && request.headers.get('Origin') === url.origin && !await isReady(db)) {
          return response(request,env,503,{status:"ERROR",error:{code:"AUTH_UNAVAILABLE"}});
        }
        return handleV13(request,env,db);
      }
      if (CLOUD_HTML.has(path) || STATIC.has(path)) {
        if (!db || !originIsCloud(url,env) || request.method !== 'GET') return missing();
        if (STATIC.has(path)) return env.ASSETS.fetch(request);
        if (path === '/cloud/workspace' && !parseSession(request.headers.get('Cookie'))) {
          return new Response(null,{status:303,headers:{Location:'/signin','Cache-Control':'no-store'}});
        }
        return htmlResponse(await env.ASSETS.fetch(new Request(new URL(CLOUD_HTML.get(path),url))));
      }
      if(path !== "/" && path !== "/health" && path !== "/api/v1/capabilities") return missing();
      if(request.method === "OPTIONS") {
        if(!allowedOrigin(request,env)) return response(request,env,403,{status:"ERROR",error:{code:"ORIGIN_NOT_ALLOWED"}});
        return new Response(null,{status:204,headers:headersFor(request,env)});
      }
      if(request.method !== "GET") return response(request,env,405,{status:"ERROR",error:{code:"METHOD_NOT_ALLOWED"}});
      const available = await isReady(db);
      if(path === "/api/v1/capabilities") {
        return response(request,env,200,{status:"OK",version:1,features:{
          cloud_auth:{available,reason:available?null:db?"DATABASE_UNAVAILABLE":"NOT_CONFIGURED"},
          cloud_files:{available:false,reason:"NOT_IMPLEMENTED"},
          cloud_logs:{available:false,reason:"NOT_IMPLEMENTED"},
          local_gateway:{available:false,reason:"DEVICE_LOCAL_ONLY"},
          database:{available,reason:available?null:"NOT_VERIFIED"}
        },local_gateway_exposed:false});
      }
      return response(request,env,200,{status:"OK",service:"cluster-new-o-api",mode:available?"cloud-v13":"bootstrap",cloud_auth:available,database_verified:available,local_gateway_exposed:false});
    }
  };
}
export default makeWorker();

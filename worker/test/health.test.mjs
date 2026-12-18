import {test} from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.mjs";
const env = {ALLOWED_ORIGIN:"https://xcxc84584-prog.github.io",APP_ENV:"production",AUDIT_DATABASE_URL:"never-expose"};
const req = (path, init) => new Request("https://worker.test"+path,init);
test("health is public and contains no credentials or false readiness", async()=>{
 const r=await worker.fetch(req("/health"),env);
 assert.equal(r.status,200); const b=await r.json(); assert.equal(b.database_verified,false); assert.equal(b.cloud_auth,false); assert(!JSON.stringify(b).includes("never-expose"));
});
test("reject sensitive and unsupported routes", async()=>{
 assert.equal((await worker.fetch(req("/api/v1/auth/login",{method:"POST"}),env)).status,404);
 assert.equal((await worker.fetch(req("/health",{method:"POST"}),env)).status,405);
});
test("only allowed CORS origin gets header",async()=>{
 for(const origin of [env.ALLOWED_ORIGIN,"https://evil.test"]){
  const r=await worker.fetch(req("/health",{headers:{Origin:origin}}),env);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"),origin===env.ALLOWED_ORIGIN?origin:null);
 }
});

test("default GitHub Pages origin is allowed without extra env setup",async()=>{
 const r=await worker.fetch(req("/health",{headers:{Origin:"https://xcxc84584-prog.github.io"}}),{});
 assert.equal(r.headers.get("Access-Control-Allow-Origin"),"https://xcxc84584-prog.github.io");
});
test("preflight allows only configured origins",async()=>{
 const ok=await worker.fetch(req("/health",{method:"OPTIONS",headers:{Origin:env.ALLOWED_ORIGIN}}),env);
 assert.equal(ok.status,204);
 assert.equal(ok.headers.get("Access-Control-Allow-Origin"),env.ALLOWED_ORIGIN);
 const denied=await worker.fetch(req("/health",{method:"OPTIONS",headers:{Origin:"https://evil.test"}}),env);
 assert.equal(denied.status,403);
 assert.equal(denied.headers.get("Access-Control-Allow-Origin"),null);
});

test("capability contract never claims cloud authentication or local access",async()=>{
 const r=await worker.fetch(req("/api/v1/capabilities",{headers:{Origin:env.ALLOWED_ORIGIN}}),env);
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.version,1);
 assert.equal(body.features.cloud_auth.available,false);
 assert.equal(body.features.cloud_files.available,false);
 assert.equal(body.features.local_gateway.available,false);
 assert.equal(body.local_gateway_exposed,false);
 assert.equal(r.headers.get("Access-Control-Allow-Origin"),env.ALLOWED_ORIGIN);
});

test("public API sends security response headers",async()=>{
 const r=await worker.fetch(req("/health"),env);
 assert.equal(r.headers.get("X-Content-Type-Options"),"nosniff");
 assert.equal(r.headers.get("X-Frame-Options"),"DENY");
 assert.equal(r.headers.get("Referrer-Policy"),"no-referrer");
 assert.match(r.headers.get("Content-Security-Policy"),/default-src 'none'/);
});

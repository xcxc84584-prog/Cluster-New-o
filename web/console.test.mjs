import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html=fs.readFileSync(new URL("./index.html",import.meta.url),"utf8");
const source=fs.readFileSync(new URL("./console.js",import.meta.url),"utf8");

test("login entry is explicit, non-credential-collecting and cloud-disabled by default",()=>{
 assert.match(html,/id="loginDialog"/);
 assert.match(html,/id="cloudLogin" disabled/);
 assert.match(html,/href="http:\/\/127\.0\.0\.1:8000\/"/);
 assert.doesNotMatch(html,/<input[^>]+type="password"/);
 assert.match(source,/\$\("cloudLogin"\)\.disabled = !ready/);
 assert.match(source,/API \+ "\/signin"/);
});

test("public console does not query localhost or store credentials",()=>{
 assert.doesNotMatch(source,/fetch\(\s*["']http:\/\/127\.0\.0\.1/);
 assert.doesNotMatch(source,/localStorage\.setItem\([^)]*(token|password|secret)/i);
 assert.match(source,/Promise\.allSettled/);
});

test("all six languages contain every login translation",()=>{
 const keys=["login","loginTitle","loginHint","localLogin","cloudLogin","close"];
 for(const lang of ['"zh-TW"', "en", "fr", "ja", "es", "hi"]){
   assert.ok(source.includes(lang+":"),lang);
 }
 for(const key of keys){
   const hits=source.match(new RegExp("\\b"+key+":","g"))||[];
   assert.equal(hits.length,6,key);
 }
});

test("browser source parses and retains CSP",()=>{
 new vm.Script(source);
 assert.match(html,/script-src 'self'/);
 assert.match(html,/src="\.\/console\.js"/);
});

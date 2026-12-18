"use strict";
const API = "https://cluster-new-o-api.xcxc84584.workers.dev";
const LOCAL = "http://127.0.0.1:8000";
const $ = id => document.getElementById(id);
async function check(url, timeoutMs=3500) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {method:"GET", cache:"no-store", signal:controller.signal});
    const type = response.headers.get("content-type") || "";
    if (!response.ok || !type.includes("application/json")) throw Error("HTTP or content type mismatch");
    return await response.json();
  } finally { clearTimeout(timeout); }
}
async function refresh() {
  $("cloudStatus").textContent="檢查中…";
  $("localStatus").textContent="檢查中…";
  const results=await Promise.allSettled([check(API+"/health"),check(LOCAL+"/health")]);
  const cloud=results[0];
  if (cloud.status==="fulfilled" && cloud.value.status==="OK") {
    $("cloudStatus").textContent="正常（"+String(cloud.value.mode||"unknown")+"）";
    $("authStatus").textContent=cloud.value.cloud_auth===true?"已啟用":"尚未啟用";
    $("dbStatus").textContent=cloud.value.database_verified===true?"已驗證":"尚未驗證";
  } else {
    $("cloudStatus").textContent="無法驗證（可能是網路或 CORS 設定）";
    $("authStatus").textContent="未知";
    $("dbStatus").textContent="未知";
  }
  const local=results[1];
  $("localStatus").textContent=local.status==="fulfilled" && local.value.status==="OK"?"可連接":"未連接／無法從瀏覽器驗證";
}
document.querySelectorAll("[data-panel]").forEach(button=>button.addEventListener("click",()=>{
  document.querySelectorAll(".panel").forEach(panel=>panel.hidden=panel.id!==button.dataset.panel);
}));
$("refresh").addEventListener("click",refresh);
refresh();

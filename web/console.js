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
  const results=await Promise.allSettled([check(API+"/health"),check(LOCAL+"/health"),check(API+"/api/v1/capabilities")]);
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
  const capabilities=results[2];
  const cloudEnabled=capabilities.status==="fulfilled" && capabilities.value.features?.cloud_auth?.available===true;
  $("cloudLogin").disabled=true; // Enable only after the real OAuth/session flow is integrated.
  $("cloudLogin").dataset.available=String(cloudEnabled);
  const local=results[1];
  $("localStatus").textContent=local.status==="fulfilled" && local.value.status==="OK"?"可連接":"未連接／無法從瀏覽器驗證";
}
document.querySelectorAll("[data-panel]").forEach(button=>button.addEventListener("click",()=>{
  document.querySelectorAll(".panel").forEach(panel=>panel.hidden=panel.id!==button.dataset.panel);
}));
$("refresh").addEventListener("click",refresh);

const translations = {
 "zh-TW":{subtitle:"Cluster 控制台 · 網頁基礎版",theme:"全域色盤",language:"語言",cloudLabel:"雲端 API：",localLabel:"本機 Gateway：",authLabel:"雲端帳號：",dbLabel:"資料庫：",workspace:"工作空間",permissions:"權限",logs:"日誌",refresh:"重新檢查",login:"登入",loginTitle:"登入 Cluster",loginHint:"雲端登入尚未啟用；本機登入需啟動 Gateway。此頁不會收集帳號或密碼。",localLogin:"開啟本機登入",cloudLogin:"雲端登入（尚未啟用）",close:"關閉"},
 en:{subtitle:"Cluster console · Foundation",theme:"Theme",language:"Language",cloudLabel:"Cloud API: ",localLabel:"Local Gateway: ",authLabel:"Cloud account: ",dbLabel:"Database: ",workspace:"Workspace",permissions:"Permissions",logs:"Logs",refresh:"Refresh",login:"Sign in",loginTitle:"Sign in to Cluster",loginHint:"Cloud sign-in is not enabled. Start the local Gateway to sign in. This page does not collect credentials.",localLogin:"Open local sign-in",cloudLogin:"Cloud sign-in (unavailable)",close:"Close"},
 fr:{subtitle:"Console Cluster · Base",theme:"Thème",language:"Langue",cloudLabel:"API cloud : ",localLabel:"Passerelle locale : ",authLabel:"Compte cloud : ",dbLabel:"Base de données : ",workspace:"Espace de travail",permissions:"Autorisations",logs:"Journaux",refresh:"Actualiser",login:"Connexion",loginTitle:"Connexion à Cluster",loginHint:"La connexion cloud n’est pas activée. Démarrez la passerelle locale. Cette page ne collecte aucun identifiant.",localLogin:"Connexion locale",cloudLogin:"Connexion cloud (indisponible)",close:"Fermer"},
 ja:{subtitle:"Cluster コンソール · 基本版",theme:"テーマ",language:"言語",cloudLabel:"クラウド API：",localLabel:"ローカル Gateway：",authLabel:"クラウドアカウント：",dbLabel:"データベース：",workspace:"ワークスペース",permissions:"権限",logs:"ログ",refresh:"更新",login:"ログイン",loginTitle:"Cluster にログイン",loginHint:"クラウドログインは未対応です。ローカル Gateway を起動してください。このページは認証情報を収集しません。",localLogin:"ローカルログイン",cloudLogin:"クラウドログイン（未対応）",close:"閉じる"},
 es:{subtitle:"Consola Cluster · Base",theme:"Tema",language:"Idioma",cloudLabel:"API en la nube: ",localLabel:"Gateway local: ",authLabel:"Cuenta: ",dbLabel:"Base de datos: ",workspace:"Espacio de trabajo",permissions:"Permisos",logs:"Registros",refresh:"Actualizar",login:"Iniciar sesión",loginTitle:"Entrar a Cluster",loginHint:"El inicio de sesión en la nube no está disponible. Inicie el Gateway local. Esta página no recopila credenciales.",localLogin:"Inicio local",cloudLogin:"Inicio en nube (no disponible)",close:"Cerrar"},
 hi:{subtitle:"Cluster कंसोल · आधार",theme:"थीम",language:"भाषा",cloudLabel:"क्लाउड API: ",localLabel:"लोकल Gateway: ",authLabel:"क्लाउड खाता: ",dbLabel:"डेटाबेस: ",workspace:"कार्यस्थान",permissions:"अनुमतियाँ",logs:"लॉग",refresh:"रीफ़्रेश"}
};
function preference(key,allowed,fallback){
 try { const value=localStorage.getItem("cluster."+key);return allowed.includes(value)?value:fallback; }
 catch {return fallback;}
}
function savePreference(key,value) {try{localStorage.setItem("cluster."+key,value);}catch{/* storage blocked */}}
function applyTheme(theme) {
 document.documentElement.dataset.theme=theme;
 $("theme").value=theme;
 savePreference("theme",theme);
}
function applyLanguage(lang) {
 const dict=translations[lang]||translations["zh-TW"];
 document.documentElement.lang=lang;
 $("language").value=lang;
 document.querySelectorAll("[data-i18n]").forEach(el=>{
   const key=el.dataset.i18n;
   if(Object.prototype.hasOwnProperty.call(dict,key))el.textContent=dict[key];
 });
 savePreference("language",lang);
}
const themes=["purple","gray","light","blue","green"];
applyTheme(preference("theme",themes,"purple"));
applyLanguage(preference("language",Object.keys(translations),"zh-TW"));
$("theme").addEventListener("change",e=>applyTheme(themes.includes(e.target.value)?e.target.value:"purple"));
$("language").addEventListener("change",e=>applyLanguage(translations[e.target.value]?e.target.value:"zh-TW"));

$("openLogin").addEventListener("click",()=>$("loginDialog").showModal());
$("cloudLogin").addEventListener("click",()=>{ if($("cloudLogin").dataset.available==="true") window.alert("雲端登入流程尚未整合，請勿輸入密碼。"); });
refresh();

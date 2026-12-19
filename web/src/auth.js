// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
/* Cognito sign-in for the hosted console (authorization code + PKCE, no client secret).
 Only active when /config.js defines window.SECLOOP_AUTH (hosted deployment); locally (scripts/console-server.py on
 127.0.0.1) it does nothing. Tokens live in sessionStorage (this tab only). */
const root = window;
const C = root.SECLOOP_AUTH;
const K = "secloop-auth";
const redirect = () => location.origin + "/";
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const load = () => { try { return JSON.parse(sessionStorage.getItem(K) || "null"); } catch { return null; } };
const store = (t) => sessionStorage.setItem(K, JSON.stringify(t));

async function token(body) {
  const r = await fetch(`https://${C.domain}/oauth2/token`, {method: "POST", headers: {"Content-Type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams(Object.assign({client_id: C.clientId}, body))});
  if (!r.ok) throw new Error("登录失败：" + r.status);
  const j = await r.json();
  return {access: j.access_token, id: j.id_token, refresh: j.refresh_token || (load() || {}).refresh, exp: Date.now() + (j.expires_in - 60) * 1000};
}
let pending = null;   // one sign-in / code exchange at a time: pages call the API in parallel
async function login() {
  const verifier = rand(48), state = rand(16);
  sessionStorage.setItem(K + "-pkce", JSON.stringify({verifier, state, back: location.pathname + location.hash}));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  location.assign(`https://${C.domain}/oauth2/authorize?` + new URLSearchParams({response_type: "code", client_id: C.clientId, redirect_uri: redirect(),
    scope: "openid email profile", state, code_challenge_method: "S256", code_challenge: challenge}));
  return new Promise(() => {});   // navigating away
}
async function ensureOnce() {
  const q = new URLSearchParams(location.search);
  if (q.get("code")) {
    const p = JSON.parse(sessionStorage.getItem(K + "-pkce") || "{}");
    sessionStorage.removeItem(K + "-pkce");
    if (!p.state || p.state !== q.get("state")) { history.replaceState(null, "", "/"); return login(); }   // stale or foreign callback: start over
    store(await token({grant_type: "authorization_code", code: q.get("code"), redirect_uri: redirect(), code_verifier: p.verifier}));
    history.replaceState(null, "", p.back || "/");
    if ((p.back || "/").split("#")[0] !== "/") { location.reload(); return new Promise(() => {}); }
  }
  let t = load();
  if (t && Date.now() > t.exp && t.refresh) { try { t = await token({grant_type: "refresh_token", refresh_token: t.refresh}); store(t); } catch { t = null; } }
  if (!t || Date.now() > t.exp) return login();
  return t;
}
const ensure = () => (pending ||= ensureOnce().finally(() => { pending = null; }));
const Auth = {
  enabled: !!C,
  async headers() { if (!C) return {}; const t = await ensure(); return {Authorization: "Bearer " + t.access}; },
  async fetch(path, opt = {}) {
    const r = await fetch(path, Object.assign({}, opt, {headers: Object.assign({}, opt.headers || {}, await Auth.headers())}));
    if (r.status === 401 && C) { sessionStorage.removeItem(K); await ensure(); return new Promise(() => {}); }   // token rejected: sign in again (once)
    return r;
  },
  logout() {
    sessionStorage.removeItem(K);
    if (C) location.assign(`https://${C.domain}/logout?` + new URLSearchParams({client_id: C.clientId, logout_uri: redirect()}));
  },
};
export default Auth;

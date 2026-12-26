// Growth & Risk 방명록 — 익명 작성, 관리자 승인 후 공개.
// 공개: GET /entries (승인된 글), POST /entries (새 글 = 승인 대기), GET /pending-count
// 관리: GET /admin (Basic 인증, 비밀번호 = Worker 비밀값 ADMIN_PASSWORD), POST /admin/approve|delete
import { DurableObject } from "cloudflare:workers";

const NAME_MAX = 20, MSG_MAX = 500, LIST_MAX = 200;

export class Guestbook extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS entries(
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, message TEXT NOT NULL,
      created INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS hits(k TEXT NOT NULL, ts INTEGER NOT NULL)`);
  }
  list(approvedOnly) {
    const q = approvedOnly
      ? `SELECT id,name,message,created FROM entries WHERE approved=1 ORDER BY id DESC LIMIT ${LIST_MAX}`
      : `SELECT id,name,message,created,approved FROM entries ORDER BY approved ASC, id DESC LIMIT 500`;
    return this.sql.exec(q).toArray();
  }
  pending() { return this.sql.exec(`SELECT COUNT(*) AS n FROM entries WHERE approved=0`).one().n; }
  add(name, message, key) {
    const now = Date.now();
    this.sql.exec(`DELETE FROM hits WHERE ts < ?`, now - 86400000);
    const last = this.sql.exec(`SELECT COUNT(*) AS n, MAX(ts) AS t FROM hits WHERE k=?`, key).one();
    if (last.t && now - last.t < 60000) return "slow";
    if (last.n >= 2) return "daily";
    if (this.pending() >= 300) return "full";
    this.sql.exec(`INSERT INTO hits(k,ts) VALUES(?,?)`, key, now);
    this.sql.exec(`INSERT INTO entries(name,message,created) VALUES(?,?,?)`, name, message, now);
    return "ok";
  }
  approve(id) { this.sql.exec(`UPDATE entries SET approved=1 WHERE id=?`, id); }
  remove(id) { this.sql.exec(`DELETE FROM entries WHERE id=?`, id); }
}

const json = (obj, status, cors) =>
  new Response(JSON.stringify(obj), { status: status || 200, headers: { "content-type": "application/json; charset=utf-8", ...(cors || {}) } });

function corsFor(req, env) {
  const o = req.headers.get("Origin") || "";
  const ok = (env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
  if (!ok.includes(o)) return {};
  return { "Access-Control-Allow-Origin": o, "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
           "Access-Control-Allow-Headers": "content-type", "Vary": "Origin" };
}

const clean = (s, max) => String(s || "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").replace(/\r\n?/g, "\n").trim().slice(0, max);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function sha(s) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].slice(0, 12).map(x => x.toString(16).padStart(2, "0")).join("");
}

function authed(req, env) {
  const pw = env.ADMIN_PASSWORD || "";
  if (pw.length < 8) return false;
  const h = req.headers.get("Authorization") || "";
  if (!h.startsWith("Basic ")) return false;
  let dec = "";
  try { dec = atob(h.slice(6)); } catch { return false; }
  const given = dec.slice(dec.indexOf(":") + 1);
  if (given.length !== pw.length) return false;
  let d = 0;
  for (let i = 0; i < pw.length; i++) d |= given.charCodeAt(i) ^ pw.charCodeAt(i);
  return d === 0;
}

function adminPage(rows) {
  const fmt = t => new Date(t + 9 * 3600000).toISOString().slice(0, 16).replace("T", " ");
  const tr = rows.map(r => `<tr class="${r.approved ? "" : "p"}"><td>${r.approved ? "공개" : "대기"}</td><td>${fmt(r.created)}</td><td><b>${esc(r.name)}</b><br>${esc(r.message).replace(/\n/g, "<br>")}</td><td>
${r.approved ? "" : `<form method="post" action="/admin/approve"><input type="hidden" name="id" value="${r.id}"><button>공개</button></form>`}
<form method="post" action="/admin/delete" onsubmit="return confirm('지울까요?')"><input type="hidden" name="id" value="${r.id}"><button>삭제</button></form></td></tr>`).join("");
  return `<!DOCTYPE html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>방명록 관리</title>
<style>body{font:15px/1.5 system-ui,sans-serif;margin:16px;color:#111}table{border-collapse:collapse;width:100%}td{border-top:1px solid #ddd;padding:8px 6px;vertical-align:top}tr.p{background:#fff8e1}form{display:inline}button{margin:2px;padding:6px 10px}</style>
<h1>방명록 관리</h1><p>대기 글은 공개를 눌러야 사이트에 보임.</p><table>${tr || "<tr><td>글 없음</td></tr>"}</table></html>`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const gb = env.GB.get(env.GB.idFromName("main"));
    const cors = corsFor(req, env);

    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    if (url.pathname === "/entries" && req.method === "GET") {
      const rows = await gb.list(true);
      return json(rows.map(r => ({ name: r.name, message: r.message, created: r.created })), 200, { ...cors, "Cache-Control": "public, max-age=60" });
    }
    if (url.pathname === "/entries" && req.method === "POST") {
      if (!cors["Access-Control-Allow-Origin"]) return json({ error: "origin" }, 403);
      let b;
      try { b = await req.json(); } catch { return json({ error: "bad" }, 400, cors); }
      if (b.website) return json({ ok: true }, 200, cors); // 스팸봇용 숨은 칸
      const name = clean(b.name, NAME_MAX), message = clean(b.message, MSG_MAX);
      if (!name || message.length < 2) return json({ error: "empty" }, 400, cors);
      const key = await sha((req.headers.get("CF-Connecting-IP") || "") + new Date().toISOString().slice(0, 10));
      const r = await gb.add(name, message, key);
      if (r !== "ok") return json({ error: r }, 429, cors);
      return json({ ok: true }, 200, cors);
    }
    if (url.pathname === "/pending-count") return json({ pending: await gb.pending() }, 200, cors);

    if (url.pathname.startsWith("/admin")) {
      if (!authed(req, env)) return new Response("비밀번호 필요", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="guestbook", charset="UTF-8"' } });
      if (req.method === "POST") {
        const o = req.headers.get("Origin");
        if (o && o !== url.origin) return new Response("origin", { status: 403 });
        const f = await req.formData();
        const id = parseInt(f.get("id"), 10);
        if (id > 0) { if (url.pathname === "/admin/approve") await gb.approve(id); else if (url.pathname === "/admin/delete") await gb.remove(id); }
        return Response.redirect(url.origin + "/admin", 303);
      }
      return new Response(adminPage(await gb.list(false)), { headers: { "content-type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY" } });
    }
    return new Response("Growth & Risk 방명록", { headers: { "content-type": "text/plain; charset=utf-8" } });
  },
};

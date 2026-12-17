// Wadland Finance preview: website quote form + office system sign-in, load and save.
// Runs on the shared wdg-apps Supabase project. Sample data only until Andrew signs up.
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "content-type",
  "Access-Control-Max-Age": "86400",
};
const out = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": "no-store" } });
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha = async (s: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const FIELDS: Record<string, number> = { name: 100, business: 120, phone: 40, email: 160, location: 120, asset: 80, price: 30, deposit: 30, term: 30, supplier: 160, message: 2000 };
const MAX = 2_000_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const uuid = (v: unknown) => (typeof v === "string" && UUID.test(v) ? v : null);

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  if (req.method !== "POST") return out(405, { error: "method" });
  let b: Record<string, unknown>;
  try {
    if (Number(req.headers.get("content-length") || 0) > MAX) return out(413, { error: "size" });
    const raw = await req.text();
    if (raw.length > MAX) return out(413, { error: "size" });
    b = JSON.parse(raw);
    if (!b || typeof b !== "object" || Array.isArray(b)) throw 0;
  } catch { return out(400, { error: "bad request" }); }

  const ip = (req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for") || "unknown").split(",")[0].trim();
  const who = (await sha("wadland:" + ip)).slice(0, 24);
  try {
    if (b.action === "enquiry") {
      if (typeof b.website === "string" && b.website.trim()) return out(200, { ok: true }); // hidden box: robots only
      const src = (b.fields && typeof b.fields === "object" ? b.fields : {}) as Record<string, unknown>;
      const f: Record<string, string> = {};
      for (const k of Object.keys(FIELDS)) {
        const v = src[k];
        if (typeof v === "string" && v.trim()) f[k] = Array.from(v.trim().toWellFormed().replaceAll("\0", "")).slice(0, FIELDS[k]).join("");
      }
      if (!f.name || !f.phone || src.consent !== true) return out(400, { error: "name, phone and consent are needed" });
      const { data, error } = await db.rpc("wadland_enquiry", { p_who: who, p_fields: f, p_id: uuid(b.id) });
      if (error) throw error;
      return data === "ok" ? out(200, { ok: true }) : out(429, { error: "busy" });
    }
    if (b.action === "login") {
      if (typeof b.code !== "string" || b.code.length > 100) return out(401, { error: "code" });
      const token = hex(crypto.getRandomValues(new Uint8Array(32)).buffer as ArrayBuffer);
      const { data, error } = await db.rpc("wadland_login", { p_who: who, p_code: b.code.trim().toUpperCase(), p_token_hash: await sha(token) });
      if (error) throw error;
      return data === "ok" ? out(200, { token }) : out(data === "busy" ? 429 : 401, { error: data });
    }
    if (typeof b.token !== "string" || b.token.length !== 64) return out(401, { error: "signed out" });
    const th = await sha(b.token);
    if (b.action === "load") {
      const { data, error } = await db.rpc("wadland_load", { p_token_hash: th, p_version: Number.isSafeInteger(b.version) ? b.version : -1 });
      if (error) throw error;
      return data ? out(200, data) : out(401, { error: "signed out" });
    }
    if (b.action === "save") {
      const d = b.data as { deals?: unknown } | null;
      if (!d || typeof d !== "object" || !Array.isArray(d.deals) || !Number.isSafeInteger(b.version)) return out(400, { error: "data" });
      const merged = (Array.isArray(b.merged) ? b.merged : []).filter((x) => uuid(x)).slice(0, 50);
      const { data, error } = await db.rpc("wadland_save", { p_token_hash: th, p_version: b.version, p_data: d, p_merged: merged, p_op: uuid(b.op), p_prev: uuid(b.prev) });
      if (error) throw error;
      if (!data) return out(401, { error: "signed out" });
      return out(data.conflict ? 409 : 200, data);
    }
    if (b.action === "logout") {
      const { error } = await db.rpc("wadland_logout", { p_token_hash: th });
      if (error) throw error;
      return out(200, { ok: true });
    }
    return out(400, { error: "action" });
  } catch (e) {
    console.error("wadland", b.action, (e as Error)?.message || e);
    return out(500, { error: "server" });
  }
});

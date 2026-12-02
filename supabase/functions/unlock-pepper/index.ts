// Returns a per-user, per-slot pepper: HMAC-SHA256(UNLOCK_PEPPER, user id | kind | salt).
// The secret lives only in this function's environment, never in the database, so a copy of the
// database alone is not enough to try PINs offline. The caller must be a signed-in Google user;
// the user id comes from Supabase Auth, never from the request body.
const ORIGIN = "https://myblooddonordiary.github.io";
const cors = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Max-Age": "600",
  "Vary": "Origin",
};
function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" } });
}
const enc = new TextEncoder();
let keyP: Promise<CryptoKey> | null = null;

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (req.method !== "POST") return reply(405, { error: "method" });
  const secret = Deno.env.get("UNLOCK_PEPPER") || "";
  if (secret.length < 32) return reply(503, { error: "not_configured" });
  const auth = req.headers.get("authorization") || "";
  if (!/^Bearer [A-Za-z0-9._-]{20,4096}$/.test(auth)) return reply(401, { error: "auth" });
  // the app's own publishable key (sent by the browser) is enough to ask Auth who this token belongs to
  const apikey = req.headers.get("apikey") || Deno.env.get("SUPABASE_ANON_KEY") || "";
  if (!/^[A-Za-z0-9._-]{20,400}$/.test(apikey)) return reply(401, { error: "auth" });
  const base = Deno.env.get("SUPABASE_URL") || "";
  const u = await fetch(base + "/auth/v1/user", { headers: { authorization: auth, apikey } });
  if (!u.ok) return reply(401, { error: "auth" });
  const user = await u.json();
  const uid = String(user && user.id || "");
  const provider = user && user.app_metadata && user.app_metadata.provider;
  if (!/^[0-9a-f-]{36}$/.test(uid) || provider !== "google" || user.is_anonymous) return reply(403, { error: "forbidden" });
  let body: { kind?: string; salt?: string } = {};
  try { body = await req.json(); } catch { return reply(400, { error: "body" }); }
  const kind = body.kind, salt = body.salt;
  if ((kind !== "pin" && kind !== "answer") || typeof salt !== "string" || !/^[A-Za-z0-9+/=]{16,64}$/.test(salt)) return reply(400, { error: "input" });
  if (!keyP) keyP = crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await keyP, enc.encode(uid + "|" + kind + "|" + salt)));
  return reply(200, { pepper: Array.from(mac).map((b) => b.toString(16).padStart(2, "0")).join("") });
});

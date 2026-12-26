import { routerAdmin, routerSetup } from "./router-admin.js";
import { accountRoute, attachUser, sessionUser, accountRequired, linkOrder, linkStockSale, adminCustomers, adminCustomerOp, adminChanges, adminChangeDecide, ensureAccounts } from "./accounts.js";

/**
 * Cesspronet WiFi - Cloudflare Worker (free plan) + D1 (free plan)
 * Drop-in replacement for the old Google Apps Script backend.
 *
 * Public API (same contract as the Apps Script web app, so existing pages work unchanged):
 *   GET  /api?action=getSettings | getPlans | checkUsername&u= | getOrderStatus&order_id=
 *   POST /api  {action:createOrder|verifyPayment|sendOtp|verifyOtp| admin actions with token}
 * Router API:
 *   POST /router/sync?token=ROUTER_TOKEN   body = router report, response = RouterOS .rsc commands
 * Static:
 *   /admin.html, /verify.html served from Workers Assets
 */

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400" };
// Bump this AND the "S <n>" line in public/mikrotik/sx-sync.rsc together whenever the script changes:
// the router only re-downloads the script when its reported version differs (self-update is version-gated).
const SX_VERSION = "12";
// Bump PORTAL_GEN whenever any public/hotspot/* file changes: routers then delete and
// re-download the portal pages once (verified by the PORTALSZ size beacon in rdiag).
const PORTAL_GEN = "16";
const PORTAL_FILES = ["login.html", "alogin.html", "error.html", "logout.html", "redirect.html", "status.html", "sx.css"];
const VOUCHER_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAC_RE = /^([0-9a-fA-F]{2}[:\-]?){5}[0-9a-fA-F]{2}$/;
const USER_RE = /^[A-Za-z0-9._-]{3,32}$/;
const VALIDITY_RE = /^\d+[smhdw]$/;
const RATE_RE = /^\d+[kMG]?\/\d+[kMG]?$/;

// ---------------------------------------------------------------- utils
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json", ...CORS } });
// Every failure returns { ok:false, error:"code", message:"exact human-readable reason" }.
const ERRMSG = {
  invalid_username: "Usernames must be 3-32 characters: letters, numbers, dots, dashes or underscores.",
  invalid_password: "Password must be 4-32 characters.",
  invalid_phone: "Enter a valid phone number (digits only), for example 08031234567.",
  invalid_code: "That does not look like a voucher PIN. PINs look like AB12-CD34-EF56.",
  invalid_identifier: "Enter your device MAC address (AA:BB:CC:DD:EE:FF) or your existing username.",
  username_taken: "That username is already taken. Pick another one.",
  invalid_plan: "That plan is not available. Refresh the page and pick a current plan.",
  not_found: "Not found.",
  unknown_order: "That order no longer exists.",
  payment_not_verified: "We could not confirm that payment with the payment gateway.",
  amount_too_low: "The amount paid is less than the order total.",
  reference_already_used: "That payment reference was already used for another order.",
  gateway_disabled: "Online payment is not enabled right now. Use bank transfer.",
  too_many_attempts: "Too many attempts. Wait 15 minutes and try again.",
  bank_not_set: "Bank details are not published yet, so there is nothing to send.",
  sms_not_configured: "The SMS service is not set up yet (no SmartSMS token saved).",
  sms_gateway_error: "The SMS provider could not send the message right now.",
  unauthorized: "Your admin session is missing or expired. Sign in again.",
  unknown_action: "The server does not recognise that request.",
  bad_json: "The request body was not valid JSON.",
  bad_op: "That operation is not supported.",
  bad_status: "That order is not in a state that allows this change.",
  invalid_count: "Enter how many vouchers to create: a whole number from 1 to 200.",
  invalid_ssid: "WiFi name must be 32 characters or fewer.",
  invalid_psk: "WiFi password must be 8-63 characters (WPA2 requirement).",
  nothing_to_change: "Nothing to change - fill in at least one field (WiFi name, password or channel).",
  invalid_banner: "Banner image URL must start with https://.",
  invalid_lodge: "That lodge does not exist or is switched off.",
  internal_error: "Unexpected server error."
};
const err = (e, message, status = 200) => json({ ok: false, error: e, message: message || ERRMSG[e] || ("Request failed (" + e + ").") }, status);
const nowIso = () => new Date().toISOString();
const nowMs = () => Date.now();

function hex(buf) { return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join(""); }
async function sha256(s) { return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))); }
function randHex(n) { const b = crypto.getRandomValues(new Uint8Array(n)); return [...b].map(x => x.toString(16).padStart(2, "0")).join(""); }
function safeEq(a, b) { const ea = new TextEncoder().encode(a), eb = new TextEncoder().encode(b); if (ea.length !== eb.length) return false; let d = 0; for (let i = 0; i < ea.length; i++) d |= ea[i] ^ eb[i]; return d === 0; }
function normMac(s) { const t = String(s || "").replace(/[^0-9a-fA-F]/g, ""); return t.length === 12 ? t.toUpperCase().match(/.{2}/g).join(":") : null; }
function validitySec(v) { const m = /^(\d+)([smhdw])$/.exec(String(v || "")); if (!m) return 86400; const n = +m[1]; return n * { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[m[2]]; }
function addValidity(iso, v) { return new Date(new Date(iso).getTime() + validitySec(v) * 1000).toISOString(); }
function orderId() { return "SX-" + randHex(4).toUpperCase(); }
function voucherCode() { let s = ""; const a = crypto.getRandomValues(new Uint8Array(12)); for (let i = 0; i < 12; i++) s += VOUCHER_ALPHABET[a[i] % VOUCHER_ALPHABET.length]; return s.slice(0, 4) + "-" + s.slice(4, 8) + "-" + s.slice(8); }
function esc(s) { return String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"'); }
function profileName(planId) { return "sx_" + String(planId).replace(/[^A-Za-z0-9_]/g, "_"); }
function normPhoneNg(s) { const d = String(s || "").replace(/\D/g, ""); if (d.startsWith("234") && d.length === 13) return d; if (d.startsWith("0") && d.length === 11) return "234" + d.slice(1); if (d.length === 10 && /^[89]/.test(d)) return "234" + d; return null; }
const SMS_FEE_DEF = 10;

// Telegram is the default notification channel for ALL business activity
async function notify(env, text) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  try {
    await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text: String(text).slice(0, 3800) }) });
  } catch (e) { /* never break the request for a notification */ }
}

// SmartSMS Solutions API-x (https://developer.smartsmssolutions.com/)
async function sendSms(db, env, to, message, tag) {
  const s = await getSettings(db);
  const token = String(s.sms_token || "").trim();
  if (!token) { await audit(db, "sms", "skipped", (tag || "") + " no sms_token configured"); return { ok: false, error: "sms_not_configured", message: "SMS is not configured yet - save the SmartSMS API-x token in admin \u2192 Payments." }; }
  const phone = normPhoneNg(to);
  if (!phone) return { ok: false, error: "invalid_phone", message: "Cannot send the SMS: '" + String(to || "").trim() + "' is not a valid Nigerian phone number (use e.g. 08031234567)." };
  const fd = new FormData();
  fd.append("token", token);
  fd.append("sender", String(s.sms_sender || "").trim() || "Cesspronet");
  fd.append("to", phone);
  fd.append("message", String(message).slice(0, 800));
  fd.append("type", "0");       // plain text
  fd.append("routing", "3");    // basic route, DND numbers via corporate
  let r = null;
  try { r = await fetch("https://app.smartsmssolutions.com/io/api/client/v1/sms/", { method: "POST", body: fd }).then(x => x.json()); }
  catch (e) { await audit(db, "sms", "error", (tag || "") + " " + phone + " network"); return { ok: false, error: "sms_gateway_error", message: "Could not reach the SMS provider (app.smartsmssolutions.com). Check the internet connection and try again." }; }
  const okc = !!r && (r.code === 1000 || r.code === "1000");
  await audit(db, "sms", okc ? "sent" : "failed", (tag || "") + " " + phone + " units=" + (r && r.units_used != null ? r.units_used : "?") + (okc ? "" : " code=" + (r && r.code) + " " + String((r && r.comment) || "").slice(0, 80)));
  return okc ? { ok: true, units: r.units_used } : { ok: false, error: "sms_gateway_error", message: "The SMS provider rejected the message" + (r && r.code != null ? " (code " + r.code + ")" : " (no response code)") + (r && r.comment ? ": " + String(r.comment).slice(0, 120) : ".") };
}

async function smsFee(db) { const s = await getSettings(db); const n = Number(s.sms_fee); return Number.isFinite(n) && n > 0 ? n : SMS_FEE_DEF; }

// account passwords are encrypted at rest (plaintext only ever leaves towards the router over HTTPS sync)
async function encKey(env) { const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode((env.OTP_SALT || "dev") + "|acct-enc")); return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]); }
async function encPass(env, pw) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await encKey(env), new TextEncoder().encode(pw)); const out = new Uint8Array(12 + ct.byteLength); out.set(iv, 0); out.set(new Uint8Array(ct), 12); return btoa(String.fromCharCode(...out)); }
async function decPass(env, b64) { try { const bin = Uint8Array.from(atob(b64), c => c.charCodeAt(0)); const iv = bin.slice(0, 12), ct = bin.slice(12); const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await encKey(env), ct); return new TextDecoder().decode(pt); } catch { return null; } }

// Africa/Lagos day boundaries (WAT = UTC+1, no DST)
function lagosBoundaries() {
  const parts = new Intl.DateTimeFormat("en-CA", { timeZone: "Africa/Lagos", year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date());
  const g = t => +parts.find(p => p.type === t).value;
  const y = g("year"), m = g("month"), d = g("day");
  const dayStart = Date.UTC(y, m - 1, d) - 3600e3;
  const dow = new Date(dayStart).getUTCDay(); // 0=Sun
  const weekStart = dayStart - ((dow + 6) % 7) * 86400e3;
  const monthStart = Date.UTC(y, m - 1, 1) - 3600e3;
  return { dayStart, weekStart, monthStart };
}

// ---------------------------------------------------------------- manual code stock (works with or without the MikroTik link)
// Admin loads codes per plan (paste / CSV). Customers pay with Paystack and are handed one code from stock.
// Lives in its own table, so the router sync and the voucher system are not touched.
let STOCK_READY = false;
async function ensureStock(db) {
  if (STOCK_READY) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS code_stock (code TEXT PRIMARY KEY, plan_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'available', batch TEXT, created_at TEXT NOT NULL, sold_at TEXT, sale_ref TEXT, buyer TEXT, amount INTEGER)"),
    db.prepare("CREATE INDEX IF NOT EXISTS idx_stock_plan ON code_stock(plan_id,status)"),
    db.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_stock_ref ON code_stock(sale_ref) WHERE sale_ref IS NOT NULL")
  ]);
  STOCK_READY = true;
}

async function actStockPlans(db, lodge) {
  await ensureStock(db);
  await ensureLodges(db);
  const lid = await normLodge(db, lodge);
  const rows = await q(db, "SELECT p.plan_id,p.name,p.price,p.validity,p.rate_limit,p.shared_users,(SELECT COUNT(*) FROM code_stock s WHERE s.plan_id=p.plan_id AND s.status='available') n FROM plans p WHERE p.active=1 AND p.price>0 AND p.lodge_id=?1 ORDER BY p.price", lid);
  return json({ ok: true, plans: rows.map(r => ({ plan_id: r.plan_id, name: r.name, price: r.price, validity: r.validity, rate_limit: r.rate_limit, shared_users: r.shared_users, in_stock: r.n > 0 })) });
}

async function actAdminStock(db) {
  await ensureStock(db);
  await ensureLodges(db);
  const plans = await q(db, "SELECT p.plan_id,p.name,p.price,p.validity,p.active,p.lodge_id,(SELECT name FROM lodges l WHERE l.id=p.lodge_id) lodge_name,(SELECT COUNT(*) FROM code_stock s WHERE s.plan_id=p.plan_id AND s.status='available') available,(SELECT COUNT(*) FROM code_stock s WHERE s.plan_id=p.plan_id AND s.status='sold') sold FROM plans p ORDER BY p.price");
  const recent = await q(db, "SELECT code,plan_id,sold_at,sale_ref,buyer,amount FROM code_stock WHERE status='sold' ORDER BY sold_at DESC LIMIT 100");
  return json({ ok: true, plans, recent });
}

async function actAdminStockList(db, b) {
  await ensureStock(db);
  const st = ["available", "sold", "deleted"].includes(String(b.status)) ? String(b.status) : "available";
  const codes = await q(db, "SELECT code,status,batch,created_at,sold_at,router_id FROM code_stock WHERE plan_id=?1 AND status=?2 ORDER BY created_at DESC, rowid DESC LIMIT 500", String(b.plan_id || ""), st);
  return json({ ok: true, codes });
}

async function actSaveStockCodes(db, env, b, who) {
  await ensureStock(db);
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1", String(b.plan_id || ""));
  if (!plan) return err("invalid_plan", "Pick a plan first - '" + String(b.plan_id || "(none selected)") + "' does not exist. Create it under Plans, then load codes.");
  const raw = Array.isArray(b.codes) ? b.codes : String(b.codes || "").split(/\r?\n/);
  const seen = new Set(), codes = [], bad = [];
  for (let c of raw) {
    c = String(c).trim().replace(/^["']+|["']+$/g, "");
    if (!c) continue;
    if (!/^[A-Za-z0-9._-]{3,64}$/.test(c)) { bad.push(c); continue; }
    if (!seen.has(c)) { seen.add(c); codes.push(c); }
  }
  if (!codes.length) return err("invalid_codes", "No usable codes found. Use one code per line - letters, numbers, dot, dash or underscore, 3-64 characters." + (bad.length ? " Example rejected line: '" + bad[0].slice(0, 40) + "'." : ""));
  if (codes.length > 5000) return err("invalid_codes", "You sent " + codes.length + " codes. Load at most 5000 at a time and repeat for the rest.");
  const batch = "S" + nowIso().slice(0, 10).replace(/-/g, "") + "-" + randHex(2).toUpperCase();
  const routerId = await pickRouterId(db, plan.lodge_id, b.router_id);
  if (routerId === null) return err("invalid_router", "That router does not belong to this plan's lodge, or it is switched off.");
  let added = 0;
  for (let i = 0; i < codes.length; i += 80) {
    const res = await db.batch(codes.slice(i, i + 80).map(c => db.prepare("INSERT OR IGNORE INTO code_stock(code,plan_id,status,batch,created_at,router_id) VALUES(?1,?2,'available',?3,?4,?5)").bind(c, plan.plan_id, batch, nowIso(), routerId)));
    res.forEach(r => { added += (r.meta && r.meta.changes) || 0; });
  }
  await audit(db, who, "stockCodes", added + " x " + plan.plan_id + " batch " + batch);
  notify(env, "\u{1F4E6} Stock loaded: " + added + " codes for " + plan.name + " (batch " + batch + ") by " + who);
  return json({ ok: true, added, skipped: codes.length - added, invalid: bad.length, invalid_sample: bad.slice(0, 3), batch });
}

async function actUpdateStockCode(db, b, who) {
  await ensureStock(db);
  if (String(b.op) !== "delete") return err("bad_op", "Unsupported stock operation '" + String(b.op) + "' - only 'delete' is available.");
  const c = String(b.code || "");
  const r = await run(db, "UPDATE code_stock SET status='deleted' WHERE code=?1 AND status='available'", c);
  if (!(r.meta && r.meta.changes)) return err("not_found", "Code '" + c + "' is not in stock - it may already be sold or deleted.");
  await audit(db, who, "deleteStockCode", c);
  return json({ ok: true });
}

// Verify a Paystack payment and hand out exactly one code for it. Safe to call many times with the same reference.
async function deliverStock(db, env, ref) {
  await ensureStock(db);
  ref = String(ref || "").trim();
  if (!/^[A-Za-z0-9._-]{6,64}$/.test(ref)) return err("payment_not_verified", "No valid payment reference was sent. Complete the payment first.");
  const shape = row => json({ ok: true, code: row.code, plan: row.name || row.plan_id, validity: row.validity || "", rate_limit: row.rate_limit || "" });
  const done = await one(db, "SELECT s.code,s.plan_id,s.router_id,p.lodge_id,p.name,p.validity,p.rate_limit FROM code_stock s LEFT JOIN plans p ON p.plan_id=s.plan_id WHERE s.sale_ref=?1", ref);
  if (done) return json({ ok: true, code: done.code, plan: done.name || done.plan_id, validity: done.validity || "", rate_limit: done.rate_limit || "", router: await routerLabel(db, done.lodge_id, done.router_id) });
  const gw = await getGateway(db, env, "paystack");
  if (!gw || !gw.enabled || !gw.secret_key) return err("gateway_disabled", "Online payment is not available right now.");
  let r; try { r = await fetch("https://api.paystack.co/transaction/verify/" + encodeURIComponent(ref), { headers: { Authorization: "Bearer " + gw.secret_key } }).then(x => x.json()); } catch { return err("payment_not_verified", "Could not reach Paystack to confirm the payment. Wait a moment and check again."); }
  if (!r || r.status !== true || !r.data) return err("payment_not_verified", "Paystack could not verify reference '" + ref + "'" + (r && r.message ? ": " + String(r.message).slice(0, 120) : "."));
  const d = r.data;
  if (d.status !== "success") return err("payment_not_verified", "Paystack says this payment is not successful yet (status: " + d.status + "). If you just paid, wait a minute and check again.");
  if (d.reference !== ref) return err("payment_not_verified", "Paystack returned a different reference than the one submitted.");
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1", String((d.metadata && d.metadata.stock_plan) || ""));
  if (!plan) return err("invalid_plan", "This payment was not made for a prepaid code plan.");
  if ((d.amount || 0) < plan.price * 100) return err("amount_too_low", "Paystack shows \u20A6" + ((d.amount || 0) / 100) + " paid, but " + plan.name + " costs \u20A6" + plan.price + ".");
  const buyer = [d.customer && d.customer.email, d.metadata && d.metadata.phone].filter(Boolean).join(" ");
  let row;
  try {
    row = await one(db, "UPDATE code_stock SET status='sold',sold_at=?1,sale_ref=?2,buyer=?3,amount=?4 WHERE code=(SELECT code FROM code_stock WHERE plan_id=?5 AND status='available' ORDER BY CASE WHEN router_id='' THEN 0 ELSE 1 END, created_at, rowid LIMIT 1) RETURNING code,router_id", nowIso(), ref, buyer, Math.round((d.amount || 0) / 100), plan.plan_id);
  } catch (e) { row = await one(db, "SELECT code,router_id FROM code_stock WHERE sale_ref=?1", ref); }   // a parallel call already gave this payment its code
  if (!row) {
    notify(env, "\u26A0\uFE0F OUT OF STOCK: " + plan.name + " was paid (ref " + ref + ", \u20A6" + Math.round((d.amount || 0) / 100) + ") but no codes are left. Restock in admin \u2192 Code stock; the customer can check again with the same reference.");
    return err("out_of_stock", "Your payment was received but " + plan.name + " has no codes left right now. Keep this reference: " + ref + ". Come back to this page after the shop restocks, or contact support.");
  }
  // AUTOMATION: put the sold code on the lodge's router queue straight away. The router's next sync
  // (about 25 s) creates it, so the admin never has to push anything. Unsold codes stay only in D1.
  try {
    await db.batch([
      db.prepare("INSERT OR IGNORE INTO vouchers(code,plan_id,status,batch,created_at,router_id) VALUES(?1,?2,'new','STOCK-SALE',?3,?4)").bind(row.code, plan.plan_id, nowIso(), row.router_id || ""),
      db.prepare("INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'created','stock sale ' || ?3)").bind(row.code, nowIso(), ref)
    ]);
  } catch (e) { await audit(db, "paystack", "provisionFailed", row.code + " " + String(e && e.message || e).slice(0, 120)); }
  await audit(db, "paystack", "stockSale", ref + " " + plan.plan_id + " " + row.code);
  notify(env, "\u{1F4B0} Code sold: " + plan.name + " \u20A6" + Math.round((d.amount || 0) / 100) + " (" + (buyer || "no contact") + ") ref " + ref);
  return json({ ok: true, code: row.code, plan: plan.name, validity: plan.validity || "", rate_limit: plan.rate_limit || "", router: await routerLabel(db, plan.lodge_id, row.router_id) });
}

// Gateway secrets: a Cloudflare secret (PAYSTACK_SECRET_KEY / FLUTTERWAVE_SECRET_KEY) always wins over anything saved in the database.
const GW_ENV = { paystack: "PAYSTACK_SECRET_KEY", flutterwave: "FLUTTERWAVE_SECRET_KEY" };
async function getGateway(db, env, name) {
  const gw = await one(db, "SELECT * FROM gateways WHERE gateway=?1", String(name));
  if (!gw) return null;
  const e = env && GW_ENV[name] && env[GW_ENV[name]];
  if (e) gw.secret_key = String(e).trim();
  return gw;
}
// best-effort per-IP limiter (per Worker instance). Real flood protection = Cloudflare WAF rate-limit rule on your domain.
const HITS = new Map();
function limited(req, key, max, windowMs) {
  const ip = req.headers.get("cf-connecting-ip") || "x", k = key + "|" + ip, now = Date.now();
  const a = (HITS.get(k) || []).filter(t => now - t < windowMs);
  a.push(now); HITS.set(k, a);
  if (HITS.size > 5000) for (const [kk, v] of HITS) if (!v.length || now - v[v.length - 1] > windowMs) HITS.delete(kk);
  return a.length > max;
}

// ---------------------------------------------------------------- payment webhooks (live)
async function hmacHex(secret, data, hash) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return hex(sig);
}

// idempotent settle shared by client verify and live webhooks
async function markApproved(db, env, o, gwName, ref, amountMajor, tag) {
  if (!o) return { ok: false, reason: "unknown_order" };
  if (o.status !== "requested") return { ok: false, reason: "already_" + o.status, already: true };
  const dup = await one(db, "SELECT 1 x FROM orders WHERE reference=?1 AND order_id!=?2", ref, o.order_id);
  if (dup) return { ok: false, reason: "reference_already_used" };
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1", o.plan_id);
  const minAmount = (plan ? plan.price : 0) + (o.sms_notify ? await smsFee(db) : 0);
  if (!(amountMajor >= minAmount)) return { ok: false, reason: "amount_too_low" };
  await run(db, "UPDATE orders SET status='approved',paid_via=?1,reference=?2,amount_paid=?3,paid_at=?4,updated_at=?4 WHERE order_id=?5 AND status='requested'",
    gwName, ref, amountMajor, nowIso(), o.order_id);
  await audit(db, gwName, tag || "webhookApprove", o.order_id + " ref " + ref);
  notify(env, "\u{1F4B0} " + (tag === "autoApprove" ? "Paid" : "Webhook") + ": \u20A6" + amountMajor + " via " + gwName + " - " + o.order_id + " (" + o.identifier + ")");
  return { ok: true };
}

async function handlePaystackWebhook(db, env, req) {
  const raw = await req.text();
  const sig = req.headers.get("x-paystack-signature") || "";
  const gw = await getGateway(db, env, "paystack");
  if (!gw || !gw.secret_key) return new Response("gateway not configured", { status: 400 });
  const calc = await hmacHex(gw.secret_key, raw, "SHA-512");
  if (!safeEq(calc, sig)) return new Response("bad signature", { status: 400 });
  let b = {}; try { b = JSON.parse(raw); } catch { return new Response("bad json", { status: 400 }); }
  if (b.event !== "charge.success") return json({ ok: true, ignored: b.event });
  const d = b.data || {};
  const ref = String(d.reference || "");
  if (d.metadata && d.metadata.stock_plan) return await deliverStock(db, env, ref);   // prepaid code purchase
  const oid = String((d.metadata && d.metadata.order_id) || ref.slice(0, 11)).toUpperCase();
  const o = await one(db, "SELECT * FROM orders WHERE order_id=?1", oid);
  const r = await markApproved(db, env, o, "paystack", ref, (d.amount || 0) / 100);
  return json({ ok: true, result: r.reason || "approved" });
}

async function handleFlutterwaveWebhook(db, env, req) {
  const raw = await req.text();
  const hash = req.headers.get("verif-hash") || "";
  const s = await getSettings(db);
  const gw = await getGateway(db, env, "flutterwave");
  const expected = String(s.flw_webhook_hash || "").trim() || (gw && gw.secret_key) || "";
  if (!expected || !safeEq(expected, hash)) return new Response("bad verif-hash", { status: 400 });
  let b = {}; try { b = JSON.parse(raw); } catch { return new Response("bad json", { status: 400 }); }
  if (b.event !== "charge.completed") return json({ ok: true, ignored: b.event });
  const d = b.data || {};
  if (d.status !== "successful") return json({ ok: true, ignored: d.status });
  const ref = String(d.tx_ref || "");
  const oid = String((d.meta && d.meta.order_id) || ref.slice(0, 11)).toUpperCase();
  let amount = Number(d.amount || 0);
  // re-verify with the live API before trusting the event
  if (gw && gw.secret_key && d.id) {
    try {
      const v = await fetch("https://api.flutterwave.com/v3/transactions/" + encodeURIComponent(d.id) + "/verify", { headers: { Authorization: "Bearer " + gw.secret_key } }).then(x => x.json());
      if (!v || v.status !== "success" || !v.data || v.data.status !== "successful") return json({ ok: true, result: "verify_failed" });
      if (v.data.tx_ref !== ref) return json({ ok: true, result: "ref_mismatch" });
      amount = Number(v.data.amount || amount);
    } catch (e) { return json({ ok: true, result: "verify_unreachable" }); }
  }
  const o = await one(db, "SELECT * FROM orders WHERE order_id=?1", oid);
  const r = await markApproved(db, env, o, "flutterwave", ref, amount);
  return json({ ok: true, result: r.reason || "approved" });
}

// ---------------------------------------------------------------- db helpers
const q = (db, sql, ...args) => db.prepare(sql).bind(...args).all().then(r => r.results);
const one = (db, sql, ...args) => db.prepare(sql).bind(...args).first();
const run = (db, sql, ...args) => db.prepare(sql).bind(...args).run();

async function seed(db) {
  const n = await one(db, "SELECT COUNT(*) c FROM settings");
  if (n && n.c > 0) return;
  const defs = {
    site_name: "Cesspronet",
    site_description: "Fast, fair neighbourhood WiFi",
    welcome_text: "Sign in or buy a plan to get online.",
    login_rules_text: "HOW IT WORKS\n1. Pick a plan, pay by bank transfer or card - you are connected in about a minute.\n2. Your plan runs for its full duration on this device (speed as listed).\n3. Have a voucher PIN? Use the Voucher PIN tab.\n4. Phone account: sign in with your phone number + password on any device.\n5. When your time ends you will be brought back here to re-buy in one tap.",
    auto_trial_enabled: "0",
    trial_plan_id: "",
    trial_card_text: "First time here? Try {plan} completely FREE - no payment, no card. Enter your phone number and you are online in about 30 seconds. One free trial per customer; when it ends your number stays your login on any device.",
    support_phone: "", whatsapp_phone: "",
    outlets: "", bank_details: "",
    bank_template: "I want to buy {plan} (NGN {price}) for {identifier}. Please send bank transfer details.",
    sms_sender: "Cesspronet", sms_fee: "10", sms_token: "",
    sms_bank_template: "{site} bank transfer details: {bank_details} Quote your order ID when paying. Support: {support}",
    sms_receipt_template: "{site}: payment of NGN {amount} received for {plan}. Login: {identifier}, valid {validity}. Order {order}. Support: {support}",
    sms_active_template: "{site}: your {plan} plan is ACTIVE. Login: {identifier}, valid {validity}. Order {order}. Support: {support}",
    voucher_slip_template: "========================================\n        CESSPRONET DATA          \n      High-Speed Interne      \n========================================\nBatch:              {batch}\n\nVoucher Pin:        {pin}\n\nAllocated Data/Time : {data_time}\nRate / Price        : \u20A6{price}\nStatus              : {status}\n\n----------------------------------------\n* Enter login details on the browser page.\n* Timer starts upon first login.\n* Unused time is non-refundable.\n========================================",
    logo_url: ""
  };
  const stmts = Object.entries(defs).map(([k, v]) => db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES(?1,?2)").bind(k, v));
  stmts.push(db.prepare("INSERT OR IGNORE INTO gateways(gateway,enabled,public_key,secret_key) VALUES('paystack',0,'','')"));
  stmts.push(db.prepare("INSERT OR IGNORE INTO gateways(gateway,enabled,public_key,secret_key) VALUES('flutterwave',0,'','')"));
  stmts.push(db.prepare("INSERT OR IGNORE INTO gateways(gateway,enabled,public_key,secret_key) VALUES('monnify',0,'','')"));
  await db.batch(stmts);
}

async function getSettings(db) {
  const rows = await q(db, "SELECT key,value FROM settings");
  const s = {}; rows.forEach(r => s[r.key] = r.value);
  return s;
}

async function audit(db, who, action, detail) {
  await run(db, "INSERT INTO audit(at,who,action,detail) VALUES(?1,?2,?3,?4)", nowIso(), who, action, String(detail || "").slice(0, 400));
}

// ---------------------------------------------------------------- public actions
async function actGetSettings(db, env, lodge) {
  await ensureLodges(db);
  const settings = await getSettings(db);
  delete settings.sms_token; // never expose the SMS API token to the public portal
  const lid = await normLodge(db, lodge);
  const lg = await one(db, "SELECT id,name,address,support_phone,whatsapp_phone,bank_details FROM lodges WHERE id=?1", lid);
  if (lg) {   // a lodge's own contact and bank details win over the global ones
    if (lg.support_phone) settings.support_phone = lg.support_phone;
    if (lg.whatsapp_phone) settings.whatsapp_phone = lg.whatsapp_phone;
    if (lg.bank_details) settings.bank_details = lg.bank_details;
  }
  const grows = await q(db, "SELECT gateway,enabled,public_key,secret_key FROM gateways");
  const gateways = {}; grows.forEach(g => { const sec = !!(g.secret_key || (env && GW_ENV[g.gateway] && env[GW_ENV[g.gateway]])); gateways[g.gateway] = { enabled: !!g.enabled && sec && !!g.public_key, ready: !!g.enabled && sec && !!g.public_key, public_key: g.public_key || "" }; });
  const banners = await q(db, "SELECT id,image_url,link_url,sort FROM banners ORDER BY sort,id");
  return json({ ok: true, settings, gateways, banners, lodge: lg ? { id: lg.id, name: lg.name, address: lg.address } : null });
}

async function actGetPlans(db, lodge) {
  await ensureLodges(db);
  const lid = await normLodge(db, lodge);
  const plans = await q(db, "SELECT plan_id,name,price,validity,rate_limit,shared_users,is_featured_on_login,active,lodge_id FROM plans WHERE active=1 AND lodge_id=?1 ORDER BY price", lid);
  plans.forEach(p => p.is_featured_on_login = !!p.is_featured_on_login);
  return json({ ok: true, plans, lodge: lid });
}

async function actGetLodges(db) {
  await ensureLodges(db);
  const lodges = await q(db, "SELECT id,name,address FROM lodges WHERE active=1 ORDER BY sort,created_at");
  return json({ ok: true, lodges });
}

async function actCheckUsername(db, u) {
  u = String(u || "").trim();
  if (!USER_RE.test(u)) return err("invalid_username");
  const a = await one(db, "SELECT 1 x FROM accounts WHERE username=?1", u);
  const o = await one(db, "SELECT 1 x FROM orders WHERE identifier=?1 AND id_type!='mac' AND status IN ('approved','activated')", u);
  return json({ ok: true, available: !a && !o });
}

async function actOrderStatus(db, id) {
  const o = await one(db, "SELECT status FROM orders WHERE order_id=?1", String(id || "").toUpperCase());
  if (!o) return err("not_found", "No order exists with ID '" + String(id || "").toUpperCase() + "'. Check the order ID from your purchase - it looks like SX-1A2B3C4D.");
  return json({ ok: true, status: o.status });
}

function maskMac(m) { const p = String(m || "").split(":"); return p.length === 6 ? [p[0], p[1], "**", "**", "**", p[5]].join(":") : (m || ""); }

// public: voucher PIN status + usage history (devices masked)
// public: voucher PIN login requires a phone number - record it for follow-up
async function actRegisterVoucherPhone(db, b) {
  const c = String(b.code || "").trim().toUpperCase();
  if (!/^[A-Z0-9-]{4,20}$/.test(c)) return err("invalid_code");
  const ng = normPhoneNg(b.phone);
  if (!ng) return err("invalid_phone", "'" + String(b.phone || "").trim() + "' is not a valid Nigerian phone number. Use the form 08031234567 - we need it to reach you about your service.");
  const phone = "0" + ng.slice(3);
  const v = await one(db, "SELECT code,status,phone FROM vouchers WHERE code=?1", c);
  if (!v) return err("not_found", "No voucher with PIN '" + c + "' exists. Check the characters on your slip.");
  if (v.status === "deleted") return err("not_found", "Voucher '" + c + "' was deleted and cannot be used.");
  if (!v.phone) {
    await run(db, "UPDATE vouchers SET phone=?1 WHERE code=?2", phone, c);
    await run(db, "INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'phone',?3)", c, nowIso(), phone);
  }
  return json({ ok: true, recorded: !v.phone });
}

// public: Auto-MAC login also requires a phone number - bind it to the device's order
async function actRegisterDevicePhone(db, b) {
  const m = normMac(b.mac);
  if (!m) return err("invalid_identifier", "'" + String(b.mac || "") + "' is not a MAC address. Use the form AA:BB:CC:DD:EE:FF.");
  const ng = normPhoneNg(b.phone);
  if (!ng) return err("invalid_phone", "'" + String(b.phone || "").trim() + "' is not a valid Nigerian phone number. Use the form 08031234567 - we need it to reach you about your service.");
  const phone = "0" + ng.slice(3);
  const o = await one(db, "SELECT order_id,phone FROM orders WHERE id_type='mac' AND identifier=?1 ORDER BY created_at DESC LIMIT 1", m);
  if (!o) return err("not_found", "No plan was found for this device. Buy a plan below first (or use a voucher PIN), then connect.");
  if (!o.phone) {
    await run(db, "UPDATE orders SET phone=?1 WHERE id_type='mac' AND identifier=?2 AND (phone IS NULL OR phone='')", phone, m);
    await audit(db, "customer", "devicePhone", m + " -> " + phone);
  }
  return json({ ok: true, recorded: !o.phone, order_id: o.order_id });
}

// public: what has this device bought before? (welcome-back upsell on the login page)
async function actMacHistory(db, mac) {
  const m = normMac(mac);
  if (!m) return err("invalid_identifier", "A MAC address is required, for example AA:BB:CC:DD:EE:FF.");
  const rows = await q(db, "SELECT order_id,plan_id,status,created_at,expires_at FROM orders WHERE id_type='mac' AND identifier=?1 AND COALESCE(paid_via,'')!='trial' ORDER BY created_at DESC LIMIT 5", m);
  if (!rows.length) return json({ ok: true, found: false });
  const last = rows[0];
  const plan = await one(db, "SELECT name,price,validity FROM plans WHERE plan_id=?1", last.plan_id);
  const paid = rows.filter(r => r.status === "activated" || r.status === "approved").length;
  return json({ ok: true, found: true, last_plan_id: last.plan_id, last_plan: plan ? plan.name : last.plan_id, last_status: last.status, last_expires: last.expires_at, orders: rows.length, paid_orders: paid });
}

async function actVoucherStatus(db, code) {
  const c = String(code || "").trim().toUpperCase();
  if (!/^[A-Z0-9-]{4,20}$/.test(c)) return err("invalid_code");
  const v = await one(db, "SELECT * FROM vouchers WHERE code=?1", c);
  if (!v) return err("not_found", "No voucher with PIN '" + c + "' exists. Check the characters on your slip and try again.");
  const plan = await one(db, "SELECT name,validity,rate_limit,price FROM plans WHERE plan_id=?1", v.plan_id);
  const sessions = await q(db, "SELECT mac,first_seen,last_seen FROM voucher_sessions WHERE code=?1 ORDER BY first_seen", c);
  const events = await q(db, "SELECT at,event FROM voucher_events WHERE code=?1 ORDER BY id", c);
  let activeNow = false;
  try { const rs = await one(db, "SELECT value FROM router_state WHERE key='active_sessions'"); const list = JSON.parse(rs ? rs.value : "[]"); activeNow = Array.isArray(list) && list.some(s => s.user === c); } catch (e) { }
  return json({
    ok: true, code: c, status: v.status, plan: plan ? plan.name : v.plan_id, price: plan ? plan.price : null, validity: plan ? plan.validity : null,
    created_at: v.created_at, used_at: v.used_at, expires_at: v.expires_at, active_now: activeNow,
    devices: sessions.map(s => ({ mac: maskMac(s.mac), first_seen: s.first_seen, last_seen: s.last_seen })),
    events: events
  });
}

// admin: full unmasked usage history for one voucher
async function actAdminVoucherHistory(db, b, who) {
  const c = String(b.code || "").trim().toUpperCase();
  const v = await one(db, "SELECT phone,status FROM vouchers WHERE code=?1", c);
  const sessions = await q(db, "SELECT mac,first_seen,last_seen FROM voucher_sessions WHERE code=?1 ORDER BY first_seen", c);
  const events = await q(db, "SELECT at,event,detail FROM voucher_events WHERE code=?1 ORDER BY id", c);
  return json({ ok: true, code: c, phone: v ? v.phone : null, sessions, events });
}

// Free trial: one per customer (phone) and per device (MAC). Creates an order the router
// sync engine activates and provisions like any approved order - no payment involved.
async function startTrial(env, db, b) {
  const S = await getSettings(db);
  if (S.auto_trial_enabled !== "1") return err("trial_disabled", "The free trial is not running right now. Pick a plan below to get connected.");
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1 AND active=1", String(S.trial_plan_id || ""));
  if (!plan) return err("trial_disabled", "The free-trial plan is not configured or was deactivated (fix in admin \u2192 Branding/Plans). Pick a plan below to get connected.");
  const mac = normMac(b.identifier || b.mac || "");
  if (!mac) return err("invalid_identifier", "The free trial must be started from the WiFi login page on your device - this page was not served by the hotspot, so we cannot see the device address. Connect to the Cesspronet WiFi and open the login page again.");
  const ng = normPhoneNg(b.phone);
  if (!ng) return err("invalid_phone", "'" + String(b.phone || "").trim() + "' is not a valid Nigerian phone number. Use the form 08031234567 - your number keeps the trial (and later plans) tied to you.");
  const local = "0" + ng.slice(3);
  const prior = await one(db, "SELECT order_id,paid_via FROM orders WHERE ((id_type='mac' AND identifier=?1) OR REPLACE(REPLACE(REPLACE(COALESCE(phone,''),'+',''),' ',''),'-','') IN (?2,?3)) AND (paid_via='trial' OR status IN ('approved','activated','paid')) LIMIT 1", mac, local, ng);
  if (prior) return err("trial_used", prior.paid_via === "trial"
    ? "This device or phone number already used its free trial (" + prior.order_id + "). Pick a plan below to continue - your phone number stays your login on any device."
    : "This device or phone number already has a paid or active plan (" + prior.order_id + "), so no trial is needed. Use the Auto MAC tab or your phone number to connect.");
  const id = orderId();
  const t = nowIso();
  await run(db, "INSERT INTO orders(order_id,plan_id,id_type,identifier,phone,status,paid_via,amount_paid,created_at,updated_at) VALUES(?1,?2,'mac',?3,?4,'approved','trial',0,?5,?5)", id, plan.plan_id, mac, local, t);
  await audit(db, "customer", "trialStart", id + " " + mac + " " + local);
  notify(env, "\u{1F381} Free trial started " + id + " - " + plan.name + " (" + mac + ", tel " + local + ")");
  return json({ ok: true, trial: true, order_id: id, plan: plan.name });
}

async function actCreateOrder(db, b, env) {
  if (b.trial) return await startTrial(env, db, b);
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1 AND active=1", String(b.plan_id || ""));
  if (!plan) return err("invalid_plan", "The plan '" + String(b.plan_id || "(none selected)") + "' is not available - it was removed or deactivated. Refresh the page and pick a current plan.");
  if (b.__web && !b.__user && await accountRequired(ACCT_LIB, db)) return err("login_required", "Sign in or create a free account to buy a plan. You will come straight back to your purchase.");
  if (Number(plan.price) === 0) return err("invalid_plan", "'" + plan.name + "' cannot be ordered directly - it is the free trial. Use the \u201CStart my free trial\u201D button instead (one trial per customer), or pick a paid plan below.");
  const phone = String(b.phone || "").trim();
  if (phone && !/^\+?[0-9]{7,15}$/.test(phone)) return err("invalid_phone", "The phone number '" + phone + "' is not valid. Use digits only (for example 08031234567), or leave it blank.");

  let idType, identifier;
  if (b.account_user !== undefined || b.account_phone !== undefined || b.account_pass !== undefined) {
    let u = String(b.account_user || "").trim();
    const rawPhone = String(b.account_phone || "").trim();
    if (rawPhone) {                       // phone-number login: the number IS the account id
      const ng = normPhoneNg(rawPhone);
      if (!ng) return err("invalid_phone", "'" + rawPhone + "' is not a valid Nigerian phone number. Use the form 08031234567 - it becomes your sign-in ID.");
      u = "0" + ng.slice(3);
    }
    const p = String(b.account_pass || "");
    if (!USER_RE.test(u)) return err("invalid_username");
    if (p.length < 4 || p.length > 32) return err("invalid_password", "Your password must be 4-32 characters - the one entered has " + p.length + ".");
    const taken = await one(db, "SELECT 1 x FROM accounts WHERE username=?1", u);
    const taken2 = await one(db, "SELECT 1 x FROM orders WHERE identifier=?1 AND id_type!='mac' AND status IN ('approved','activated')", u);
    if (taken || taken2) return err("username_taken", /^0[0-9]{10}$/.test(u) ? "The phone number " + u + " already has an account. Sign in with the same phone number and your password - or choose 'This device' on that phone." : "The username '" + u + "' is already taken. Pick another one.");
    await run(db, "INSERT INTO accounts(username,pass_enc,created_at) VALUES(?1,?2,?3)", u, await encPass(this.env, p), nowIso());
    idType = "account"; identifier = u;
  } else {
    const raw = String(b.identifier || "").trim();
    const mac = normMac(raw);
    if (mac) { idType = "mac"; identifier = mac; }
    else if (USER_RE.test(raw)) {
      const acc = await one(db, "SELECT 1 x FROM accounts WHERE username=?1", raw);
      if (acc) { idType = "account"; identifier = raw; }   // renewal of an existing account
      else { idType = "device"; identifier = raw; }
    } else return err("invalid_identifier", "'" + raw + "' is not a MAC address or an existing username. Use Auto MAC, or type your username.");
  }

  const id = orderId();
  const smsNotify = !!b.sms_notify;
  const smsPhone = smsNotify ? normPhoneNg(phone) : null;
  if (smsNotify && !smsPhone) return err("invalid_phone", "SMS bank details need a valid Nigerian phone number (for example 08031234567). The number entered was '" + phone + "'.");
  const fee = smsNotify ? await smsFee(db) : 0;
  await run(db, "INSERT INTO orders(order_id,plan_id,id_type,identifier,phone,status,created_at,updated_at,sms_notify,sms_phone) VALUES(?1,?2,?3,?4,?5,'requested',?6,?7,?8,?9)",
    id, plan.plan_id, idType, identifier, phone, nowIso(), nowIso(), smsNotify ? 1 : 0, smsPhone || "");
  if (b.__user) await linkOrder(ACCT_LIB, db, b.__user.id, id);
  await audit(db, "customer", "createOrder", id + " " + plan.plan_id + " " + idType + ":" + identifier + (smsNotify ? " +SMS" : ""));
  notify(this.env, "\u{1F6D2} New order " + id + " - " + plan.name + " \u20A6" + plan.price + (fee ? " +\u20A6" + fee + " SMS" : "") + " (" + idType + ": " + identifier + ")" + (phone ? " tel " + phone : ""));
  return json({ ok: true, order_id: id, identifier, sms_fee: fee, total: plan.price + fee });
}

async function actVerifyPayment(db, env, b) {
  const o = await one(db, "SELECT * FROM orders WHERE order_id=?1", String(b.order_id || "").toUpperCase());
  if (!o) return err("not_found", "No order exists with ID '" + String(b.order_id || "").toUpperCase() + "' - there is nothing to verify.");
  if (o.status !== "requested") return json({ ok: true, already: true, status: o.status });
  const gwName = String(b.gateway || "");
  const gw = await getGateway(db, env, gwName);
  if (!gw || !gw.enabled || !gw.secret_key) return err("gateway_disabled", !gw ? "Unknown payment gateway '" + gwName + "' - supported: paystack, flutterwave." : "The " + gwName + " gateway is " + (!gw.enabled ? "not enabled" : "missing its secret key") + " (fix in admin \u2192 Payments). Use bank transfer for now.");
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1", o.plan_id);
  const minAmount = (plan ? plan.price : 0) + (o.sms_notify ? await smsFee(db) : 0);
  const ref = String(b.reference || "");
  if (!ref) return err("payment_not_verified", "No payment reference was sent. Complete the payment first, then verify it.");
  const dup = await one(db, "SELECT 1 x FROM orders WHERE reference=?1", ref);
  if (dup) return err("reference_already_used", "Payment reference '" + ref + "' was already used for another order. Pay again to get a fresh reference.");
  let paidMajor = 0;

  if (gwName === "paystack") {
    let r; try { r = await fetch("https://api.paystack.co/transaction/verify/" + encodeURIComponent(ref), { headers: { Authorization: "Bearer " + gw.secret_key } }).then(x => x.json()); } catch { return err("payment_not_verified", "Could not reach Paystack to verify the payment. Check your internet connection and try again in a minute."); }
    if (!r || r.status !== true || !r.data) return err("payment_not_verified", "Paystack could not verify reference '" + ref + "'" + (r && r.message ? ": " + String(r.message).slice(0, 120) : " (no valid response). Check the Paystack secret key in admin \u2192 Payments."));
    if (r.data.status !== "success") return err("payment_not_verified", "Paystack says this payment is not successful yet (status: " + r.data.status + "). If you just paid, wait a minute and try again.");
    if (r.data.reference !== ref) return err("payment_not_verified", "Paystack returned a different reference (" + r.data.reference + ") than the one submitted - verification failed.");
    if ((r.data.amount || 0) < minAmount * 100) return err("amount_too_low", "Paystack shows \u20A6" + ((r.data.amount || 0) / 100) + " paid, but this order needs \u20A6" + minAmount + (o.sms_notify ? " (plan price + \u20A610 SMS fee)" : "") + ".");
    if (r.data.metadata && r.data.metadata.stock_plan) return err("reference_already_used", "This payment was made for a prepaid code, not for a WiFi order.");
    if (r.data.metadata && r.data.metadata.order_id && r.data.metadata.order_id !== o.order_id) return err("reference_already_used", "This Paystack payment belongs to order " + r.data.metadata.order_id + ", not to " + o.order_id + ".");
    paidMajor = (r.data.amount || 0) / 100;
  } else if (gwName === "flutterwave") {
    let r; try { r = await fetch("https://api.flutterwave.com/v3/transactions?tx_ref=" + encodeURIComponent(ref), { headers: { Authorization: "Bearer " + gw.secret_key } }).then(x => x.json()); } catch { return err("payment_not_verified", "Could not reach Flutterwave to verify the payment. Check your internet connection and try again in a minute."); }
    const tx = r && Array.isArray(r.data) && r.data[0];
    if (!tx || tx.status !== "successful") return err("payment_not_verified", tx ? "Flutterwave says this payment is not successful (status: " + tx.status + "). If you just paid, wait a minute and try again." : "Flutterwave has no transaction with reference '" + ref + "'. Make sure the payment completed.");
    if (tx.tx_ref !== ref) return err("payment_not_verified", "Flutterwave returned a different reference (" + tx.tx_ref + ") than the one submitted - verification failed.");
    if ((tx.amount || 0) < minAmount) return err("amount_too_low", "Flutterwave shows \u20A6" + (tx.amount || 0) + " paid, but this order needs \u20A6" + minAmount + (o.sms_notify ? " (plan price + \u20A610 SMS fee)" : "") + ".");
    paidMajor = Number(tx.amount || 0);
    const dup2 = await one(db, "SELECT 1 x FROM orders WHERE reference=?1", String(tx.id));
    if (dup2) return err("reference_already_used", "Flutterwave transaction " + tx.id + " was already used to pay for another order.");
  } else return err("gateway_disabled", "Unknown payment gateway '" + gwName + "' - supported: paystack, flutterwave.");

  const res = await markApproved(db, env, o, gwName, ref, paidMajor, "autoApprove");
  if (!res.ok && !res.already) return err(res.reason || "payment_not_verified");
  return json({ ok: true, status: "approved" });
}

// ---------------------------------------------------------------- public SMS bank-details request
async function actRequestAccountSms(db, env, b) {
  const phone = normPhoneNg(b.phone);
  if (!phone) return err("invalid_phone", "Enter a valid Nigerian phone number (for example 08031234567). You entered '" + String(b.phone || "").trim() + "'.");
  const key = "smsreq:" + phone;
  const row = await one(db, "SELECT * FROM otp WHERE email=?1", key);
  if (row && row.sends >= 5 && nowMs() - row.sent_at < 15 * 60e3) return err("too_many_attempts", "You have requested the bank-details SMS 5 times in the last 15 minutes. Wait and try again - the bank details do not change.");
  const s = await getSettings(db);
  const bank = String(s.bank_details || "").trim().replace(/\s+/g, " ");
  if (!bank) return err("bank_not_set", "The operator has not published bank details yet, so there is nothing to send. Pay online or contact support.");
  const tpl = s.sms_bank_template || "{site} bank transfer details: {bank_details} Quote your order ID when paying. Support: {support}";
  const msg = tpl.replace(/\{bank_details\}/gi, bank).replace(/\{site\}/gi, s.site_name || "Cesspronet").replace(/\{support\}/gi, s.support_phone || s.site_name || "");
  const r = await sendSms(db, env, phone, msg, "bankreq");
  await run(db, "INSERT INTO otp(email,code_hash,expires_at,attempts,sends,sent_at) VALUES(?1,'',0,0,?2,?3) ON CONFLICT(email) DO UPDATE SET sends=sends+1,sent_at=?3", key, row ? row.sends + 1 : 1, nowMs());
  if (!r.ok) return err(r.error, r.message);
  return json({ ok: true });
}

// ---------------------------------------------------------------- admin auth
function adminEmails(env) { return String(env.ADMIN_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean); }

async function actSendOtp(db, env, b) {
  const email = String(b.email || "").trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ ok: true }); // do not leak the admin list
  const row = await one(db, "SELECT * FROM otp WHERE email=?1", email);
  if (row && row.sends >= 5 && nowMs() - row.sent_at < 15 * 60e3) return err("too_many_attempts", "Too many sign-in codes requested for this email (limit 5 per 15 minutes). Wait and try again.");
  if (!adminEmails(env).includes(email)) return json({ ok: true });
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  await run(db, "INSERT INTO otp(email,code_hash,expires_at,attempts,sends,sent_at) VALUES(?1,?2,?3,0,?4,?5) ON CONFLICT(email) DO UPDATE SET code_hash=?2,expires_at=?3,attempts=0,sends=sends+1,sent_at=?5",
    email, await sha256(env.OTP_SALT + "|" + email + "|" + code), nowMs() + 5 * 60e3, row ? row.sends + 1 : 1, nowMs());
  await deliverOtp(env, email, code);
  return json({ ok: true });
}

async function deliverOtp(env, email, code) {
  const msg = "Cesspronet admin sign-in code: " + code + " (valid 5 minutes)";
  if (env.RESEND_API_KEY) {
    try {
      await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" }, body: JSON.stringify({ from: env.MAIL_FROM || "noreply@", to: [email], subject: "Cesspronet admin code " + code, text: msg }) });
      return;
    } catch (e) { /* fall through */ }
  }
  if (env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) {
    try { await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text: email + " - " + msg }) }); return; } catch (e) { /* fall through */ }
  }
  console.log("[OTP] " + email + " -> " + code); // bootstrap mode: read with `wrangler tail`
}

async function actVerifyOtp(db, env, b) {
  const email = String(b.email || "").trim().toLowerCase();
  const code = String(b.otp || "").trim();
  const row = await one(db, "SELECT * FROM otp WHERE email=?1", email);
  if (!row || row.expires_at < nowMs()) return err("unauthorized", "That code has expired or was never sent. Request a new one - codes last 5 minutes.");
  if (row.attempts >= 5) return err("unauthorized", "Too many wrong attempts - this code is locked. Request a new one.");
  if (!safeEq(row.code_hash, await sha256(env.OTP_SALT + "|" + email + "|" + code))) {
    await run(db, "UPDATE otp SET attempts=attempts+1 WHERE email=?1", email);
    return err("unauthorized", "Wrong code - " + Math.max(0, 4 - row.attempts) + " attempt(s) left before this code locks. Use the most recent code sent to you.");
  }
  await run(db, "DELETE FROM otp WHERE email=?1", email);
  const tok = randHex(32);
  await run(db, "INSERT INTO tokens(tok_hash,email,expires_at) VALUES(?1,?2,?3)", await sha256(env.OTP_SALT + "|tok|" + tok), email, nowMs() + 12 * 3600e3);
  await audit(db, email, "login", "otp verified");
  return json({ ok: true, token: tok });
}

async function authAdmin(db, env, token) {
  { const su = await sessionUser(ACCT_LIB, db, env, token); if (su && su.role === "admin") return su.email; }
  if (!token) return null;
  const row = await one(db, "SELECT email,expires_at FROM tokens WHERE tok_hash=?1", await sha256(env.OTP_SALT + "|tok|" + token));
  if (!row || row.expires_at < nowMs()) return null;
  return row.email;
}

// ---------------------------------------------------------------- admin actions
async function actAdminGetAll(db, env) {
  const settings = await getSettings(db);
  const plans = await q(db, "SELECT * FROM plans ORDER BY price");
  plans.forEach(p => { p.is_featured_on_login = !!p.is_featured_on_login; p.active = !!p.active; });
  await ensureLodges(db);
  const vouchers = await q(db, "SELECT v.*,(SELECT lodge_id FROM plans p WHERE p.plan_id=v.plan_id) lodge_id FROM vouchers v ORDER BY v.created_at DESC LIMIT 500");
  const orders = await q(db, "SELECT o.*,(SELECT lodge_id FROM plans p WHERE p.plan_id=o.plan_id) lodge_id FROM orders o ORDER BY o.created_at DESC LIMIT 500");
  const banners = await q(db, "SELECT * FROM banners ORDER BY sort,id");
  const whitelist = await q(db, "SELECT * FROM whitelist ORDER BY created_at DESC");
  const grows = await q(db, "SELECT gateway,enabled,public_key,secret_key FROM gateways ORDER BY gateway");
  const auditRows = await q(db, "SELECT at,who,action,detail FROM audit ORDER BY id DESC LIMIT 300");
  const rs = await one(db, "SELECT value FROM router_state WHERE key='last_seen'");
  const lastSeen = rs ? +rs.value : 0;
  let sessions = []; try { sessions = JSON.parse((await one(db, "SELECT value FROM router_state WHERE key='active_sessions'"))?.value || "[]"); } catch { sessions = []; }
  if (!Array.isArray(sessions)) sessions = [];
  let sms_balance = null; try { sms_balance = JSON.parse((await one(db, "SELECT value FROM router_state WHERE key='sms_balance'"))?.value || "null"); } catch { sms_balance = null; }
  let wifi_clients = { stations: [], leases: [], at: null }; try { wifi_clients = JSON.parse((await one(db, "SELECT value FROM router_state WHERE key='wifi_clients'"))?.value || "null") || wifi_clients; } catch { }
  let wifi_info = null; try { wifi_info = JSON.parse((await one(db, "SELECT value FROM router_state WHERE key='wifi_info'"))?.value || "null"); } catch { wifi_info = null; }
  const lodges = await lodgeOverview(db, env);
  const b = lagosBoundaries();
  const rev = async from => (await one(db, "SELECT COALESCE(SUM(COALESCE(o.amount_paid,p.price,0)),0) s FROM orders o LEFT JOIN plans p ON p.plan_id=o.plan_id WHERE o.paid_at IS NOT NULL AND o.paid_at>=?1", new Date(from).toISOString())).s;
  const stats = {
    pending: (await one(db, "SELECT COUNT(*) c FROM orders WHERE status='requested'")).c,
    awaiting_router: (await one(db, "SELECT COUNT(*) c FROM orders WHERE status='approved'")).c,
    active: (await one(db, "SELECT COUNT(*) c FROM orders WHERE status='activated'")).c,
    vouchers_unused: (await one(db, "SELECT COUNT(*) c FROM vouchers WHERE status='new'")).c,
    sessions: sessions.length,
    revenue_today: await rev(b.dayStart), revenue_week: await rev(b.weekStart), revenue_month: await rev(b.monthStart),
    router_online: !!((lastSeen && nowMs() - lastSeen < 180e3) || lodges.some(l => l.online)),
    router_last_seen: lastSeen ? new Date(lastSeen).toISOString() : null,
    router_token_bad: !env.ROUTER_TOKEN || env.ROUTER_TOKEN.length < 16 || env.ROUTER_TOKEN.startsWith("AKfy"),
    salt_bad: !env.OTP_SALT || env.OTP_SALT.length < 8
  };
  return json({ ok: true, settings, plans, vouchers, orders, banners, whitelist, lodges, audit: auditRows, stats, sessions, sms_balance, wifi_clients, wifi_info, gateways: grows.map(g => ({ gateway: g.gateway, enabled: !!g.enabled, public_key: g.public_key || "", secret_set: !!(g.secret_key || (GW_ENV[g.gateway] && env[GW_ENV[g.gateway]])), from_env: !!(GW_ENV[g.gateway] && env[GW_ENV[g.gateway]]) })) });
}

// live hotspot sessions + force logout (queued for the next router sync tick)
async function actAdminLogout(db, env, b, who) {
  const user = String(b.user || "").trim();
  if (!user || user.length > 64) return err("invalid_identifier", "Enter the exact hotspot username to log out (1-64 characters).");
  const cmd = '/ip hotspot active remove [find where user="' + esc(user) + '"]';
  const row = await one(db, "SELECT value FROM router_state WHERE key='pending_cmds'");
  let pc = []; try { pc = JSON.parse(row ? row.value : "[]"); } catch { pc = []; }
  if (!Array.isArray(pc)) pc = [];
  pc.push(cmd);
  await run(db, "INSERT INTO router_state(key,value) VALUES('pending_cmds',?1) ON CONFLICT(key) DO UPDATE SET value=?1", JSON.stringify(pc));
  await audit(db, who, "forceLogout", user);
  notify(env, "\u{1F44B} Force-logout queued for " + user + " by " + who);
  return json({ ok: true });
}

// SmartSMS wallet balance (units) - https://developer.smartsmssolutions.com/ (GET /balance/)
async function actAdminSmsBalance(db, env, b, who) {
  const s = await getSettings(db);
  const token = String(s.sms_token || "").trim();
  if (!token) return err("sms_not_configured", "No SmartSMS token saved yet - add it in admin \u2192 Payments, then check the balance again.");
  let bal = null;
  try { bal = await fetch("https://app.smartsmssolutions.com/io/api/client/v1/balance/?token=" + encodeURIComponent(token)).then(x => x.json()); }
  catch (e) { return err("sms_gateway_error", "Could not reach the SmartSMS balance API. Check the internet connection and try again."); }
  const n = Number(bal);
  if (!Number.isFinite(n)) return err("sms_gateway_error", "SmartSMS returned an unexpected balance response: '" + String(bal).slice(0, 80) + "'. Check that the saved token is an API-x token.");
  await run(db, "INSERT INTO router_state(key,value) VALUES('sms_balance',?1) ON CONFLICT(key) DO UPDATE SET value=?1", JSON.stringify({ units: n, at: nowIso() }));
  await audit(db, who, "smsBalance", String(n));
  return json({ ok: true, units: n, at: nowIso() });
}

// change basic WiFi details (SSID / WPA2 key / channel) - queued for the next router sync
async function actAdminWifiSet(db, env, b, who) {
  const ssid = String(b.ssid || "").trim();
  const psk = String(b.psk || "");
  const freq = Math.round(Number(b.frequency));
  const cmds = [], parts = [];
  if (ssid) {
    if (ssid.length > 32) return err("invalid_ssid");
    cmds.push('/interface wireless set [find where mode="ap-bridge" and disabled=no] ssid="' + esc(ssid) + '"');
    parts.push("ssid=" + ssid);
  }
  if (psk) {
    if (psk.length < 8 || psk.length > 63) return err("invalid_psk", "WiFi password must be 8-63 characters (WPA2 requirement) - the one entered has " + psk.length + ".");
    const keyCmd = ' mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key="' + esc(psk) + '"';
    cmds.push('/interface wireless security-profiles set [find where default=yes]' + keyCmd);
    cmds.push('/interface wireless security-profiles set [find where name=[/interface wireless get [find where mode="ap-bridge" and disabled=no] security-profile]]' + keyCmd);
    parts.push("psk=changed");
  }
  if (Number.isFinite(freq) && freq >= 2412 && freq <= 2484) {
    cmds.push('/interface wireless set [find where mode="ap-bridge" and disabled=no] frequency=' + freq + ' band=b/g/n');
    parts.push("freq=" + freq);
  }
  if (!cmds.length) return err("nothing_to_change");
  const row = await one(db, "SELECT value FROM router_state WHERE key='pending_cmds'");
  let pc = []; try { pc = JSON.parse(row ? row.value : "[]"); } catch { pc = []; }
  if (!Array.isArray(pc)) pc = [];
  pc.push(...cmds);
  await run(db, "INSERT INTO router_state(key,value) VALUES('pending_cmds',?1) ON CONFLICT(key) DO UPDATE SET value=?1", JSON.stringify(pc));
  await audit(db, who, "wifiSet", parts.join(" "));
  notify(env, "\u{1F4F6} WiFi change queued by " + who + ": " + parts.join(", "));
  return json({ ok: true, queued: cmds.length });
}

async function actAdminTestSms(db, env, b, who) {  const phone = String(b.phone || "");
  const s = await getSettings(db);
  const r = await sendSms(db, env, phone, (s.site_name || "Cesspronet") + ": test SMS - your SMS token works.", "test");
  await audit(db, who, "testSms", phone + " -> " + (r.ok ? "ok" : r.error));
  return r.ok ? json({ ok: true }) : err(r.error, r.message);
}

async function actUpdateOrder(db, env, b, who) {
  const o = await one(db, "SELECT * FROM orders WHERE order_id=?1", String(b.order_id || "").toUpperCase());
  if (!o) return err("not_found", "No order with ID '" + String(b.order_id || "").toUpperCase() + "'.");
  const s = String(b.status || "");
  if (!["approved", "rejected"].includes(s)) return err("bad_status", "New status must be 'approved' or 'rejected' - got '" + s + "'.");
  if (o.status !== "requested") return err("bad_status", "Order " + o.order_id + " is already '" + o.status + "'. Only orders waiting for payment confirmation ('requested') can be approved or rejected.");
  await run(db, "UPDATE orders SET status=?1,paid_at=COALESCE(paid_at,?2),updated_at=?2,paid_via=COALESCE(paid_via,'bank') WHERE order_id=?3", s, nowIso(), o.order_id);
  await audit(db, who, "updateOrder", o.order_id + " -> " + s);
  notify(env, (s === "approved" ? "\u2705 Approved " : "\u274C Rejected ") + o.order_id + " (" + o.identifier + ") by " + who);
  return json({ ok: true });
}

async function actBulkOrders(db, env, who) {
  const r = await run(db, "UPDATE orders SET status='approved',paid_via=COALESCE(paid_via,'bank'),paid_at=COALESCE(paid_at,?1),updated_at=?1 WHERE status='requested'", nowIso());
  const n = r.meta ? r.meta.changes : 0;
  await audit(db, who, "bulkApprove", n + " orders");
  notify(env, "\u2705 Bulk approved " + n + " orders by " + who);
  return json({ ok: true, count: n });
}

async function actRevoke(db, env, b, who) {
  const o = await one(db, "SELECT * FROM orders WHERE order_id=?1", String(b.order_id || "").toUpperCase());
  if (!o) return err("not_found", "No order with ID '" + String(b.order_id || "").toUpperCase() + "'.");
  if (!["approved", "activated"].includes(o.status)) return err("bad_status", "Order " + o.order_id + " is '" + o.status + "'. Only approved or activated orders can be revoked.");
  await run(db, "UPDATE orders SET status='revoking',updated_at=?1 WHERE order_id=?2", nowIso(), o.order_id);
  await audit(db, who, "revoke", o.order_id + " " + o.identifier);
  notify(env, "\u26D4 Revoke started " + o.order_id + " (" + o.identifier + ") by " + who);
  return json({ ok: true });
}

async function actMakeVouchers(db, env, b, who) {
  const plan = await one(db, "SELECT * FROM plans WHERE plan_id=?1 AND active=1", String(b.plan_id || ""));
  if (!plan) return err("invalid_plan", "Pick an active plan first - '" + String(b.plan_id || "(none selected)") + "' is unknown or inactive.");
  const n0 = Number(b.count);
  if (!Number.isFinite(n0) || n0 < 1 || n0 > 200 || n0 !== Math.floor(n0)) return err("invalid_count", "Enter how many vouchers to create: a whole number from 1 to 200 (you entered '" + String(b.count) + "').");
  const count = n0;
  const batch = "B" + nowIso().slice(0, 10).replace(/-/g, "") + "-" + randHex(2).toUpperCase();
  const routerId = await pickRouterId(db, plan.lodge_id, b.router_id);
  if (routerId === null) return err("invalid_router", "That router does not belong to this plan's lodge, or it is switched off.");
  const codes = [];
  for (let i = 0; i < count; i++) {
    let c = voucherCode(), guard = 0;
    while (await one(db, "SELECT 1 x FROM vouchers WHERE code=?1", c) && guard++ < 20) c = voucherCode();
    codes.push(c);
  }
  const stmts = codes.map(c => db.prepare("INSERT INTO vouchers(code,plan_id,status,batch,created_at,router_id) VALUES(?1,?2,'new',?3,?4,?5)").bind(c, plan.plan_id, batch, nowIso(), routerId));
  codes.forEach(c => stmts.push(db.prepare("INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'created',?3)").bind(c, nowIso(), batch)));
  await db.batch(stmts);
  await audit(db, who, "makeVouchers", count + " x " + plan.plan_id + " batch " + batch);
  notify(env, "\u{1F39F} " + codes.length + " vouchers created for " + plan.name + " (batch " + batch + ") by " + who);
  return json({ ok: true, codes, plan: plan.name, price: plan.price, batch, plan_id: plan.plan_id, validity: plan.validity, rate_limit: plan.rate_limit });
}

async function actUpdateVoucher(db, b, who) {
  if (String(b.op) !== "delete") return err("bad_op", "Unsupported voucher operation '" + String(b.op) + "' - only 'delete' is available.");
  const v = await one(db, "SELECT * FROM vouchers WHERE code=?1", String(b.code || "").toUpperCase());
  if (!v) return err("not_found", "No voucher with PIN '" + String(b.code || "").toUpperCase() + "'.");
  await run(db, "UPDATE vouchers SET status='deleted' WHERE code=?1", v.code);
  await run(db, "INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'deleted',?3)", v.code, nowIso(), who);
  await audit(db, who, "deleteVoucher", v.code);
  return json({ ok: true });
}

async function actUpdatePlan(db, b, who) {
  const p = b.plan || {}, op = String(b.op);
  if (op === "delete") { await run(db, "DELETE FROM plans WHERE plan_id=?1", String(p.plan_id || "")); await audit(db, who, "deletePlan", p.plan_id); return json({ ok: true }); }
  if (op !== "save") return err("bad_op", "Unsupported plan operation '" + op + "' - use 'save' or 'delete'.");
  const id = String(p.plan_id || "").trim();
  if (!/^[A-Za-z0-9_]{1,24}$/.test(id)) return err("invalid_plan", "Plan ID must be 1-24 characters: letters, numbers or underscore (you entered '" + id + "').");
  if (!String(p.name || "").trim()) return err("invalid_plan", "Plan name cannot be empty.");
  if (!VALIDITY_RE.test(String(p.validity || ""))) return err("invalid_plan", "Validity must be a number + unit s/m/h/d/w, for example 12h, 1d, 7d, 30d (you entered '" + String(p.validity || "") + "').");
  if (!RATE_RE.test(String(p.rate_limit || ""))) return err("invalid_plan", "Speed limit must look like 2M/5M (upload/download, units k, M or G) - you entered '" + String(p.rate_limit || "") + "'.");
  await ensureLodges(db);
  const curPlan = await one(db, "SELECT lodge_id FROM plans WHERE plan_id=?1", id);
  let lodgeId = String(p.lodge_id || "").trim().toLowerCase() || (curPlan && curPlan.lodge_id) || DEFAULT_LODGE;
  if (!(await one(db, "SELECT 1 x FROM lodges WHERE id=?1", lodgeId))) return err("invalid_lodge", "Lodge '" + lodgeId + "' does not exist. Create it under Lodges first.");
  await run(db, "INSERT INTO plans(plan_id,name,price,validity,rate_limit,shared_users,is_featured_on_login,active,lodge_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(plan_id) DO UPDATE SET name=?2,price=?3,validity=?4,rate_limit=?5,shared_users=?6,is_featured_on_login=?7,active=?8,lodge_id=?9",
    id, String(p.name).trim(), Math.max(0, Math.round(Number(p.price) || 0)), String(p.validity), String(p.rate_limit), Math.max(1, Math.min(10, Number(p.shared_users) || 1)), p.is_featured_on_login ? 1 : 0, p.active ? 1 : 0, lodgeId);
  await audit(db, who, "savePlan", id);
  return json({ ok: true });
}

async function actSaveGateways(db, b, who) {
  const g = b.gateways || {};
  for (const name of ["paystack", "flutterwave", "monnify"]) {
    const x = g[name]; if (!x) continue;
    const cur = await one(db, "SELECT * FROM gateways WHERE gateway=?1", name);
    const sk = String(x.secret_key || "").trim();
    await run(db, "INSERT INTO gateways(gateway,enabled,public_key,secret_key) VALUES(?1,?2,?3,?4) ON CONFLICT(gateway) DO UPDATE SET enabled=?2,public_key=?3,secret_key=CASE WHEN ?4='' THEN secret_key ELSE ?4 END",
      name, x.enabled ? 1 : 0, String(x.public_key || "").trim(), sk);
    if (cur) { /* keep secret when blank handled in SQL */ }
  }
  await audit(db, who, "saveGateways", Object.keys(g).join(","));
  return json({ ok: true });
}

async function actSaveSettings(db, b, who) {
  const s = b.settings || {};
  const stmts = Object.entries(s).filter(([k]) => /^[a-z_]{2,40}$/.test(k)).map(([k, v]) => db.prepare("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2").bind(k, String(v ?? "")));
  if (stmts.length) await db.batch(stmts);
  await audit(db, who, "saveSettings", stmts.length + " keys");
  return json({ ok: true });
}

async function actBanners(db, b, who) {
  const x = b.banner || {}, op = String(b.op);
  if (op === "delete") { await run(db, "DELETE FROM banners WHERE id=?1", String(x.id || "")); await audit(db, who, "deleteBanner", x.id); return json({ ok: true }); }
  if (op !== "save") return err("bad_op", "Unsupported banner operation '" + op + "' - use 'save' or 'delete'.");
  if (!/^https:\/\/./.test(String(x.image_url || ""))) return err("invalid_banner", "Banner image URL must be a full https:// web address (you entered '" + String(x.image_url || "").slice(0, 60) + "').");
  const id = String(x.id || "") || randHex(4);
  await run(db, "INSERT INTO banners(id,image_url,link_url,sort) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET image_url=?2,link_url=?3,sort=?4",
    id, String(x.image_url), String(x.link_url || ""), Number(x.sort) || 0);
  await audit(db, who, "saveBanner", id);
  return json({ ok: true });
}

async function actWhitelist(db, b, who) {
  const mac = normMac(b.mac);
  if (!mac) return err("invalid_identifier", "'" + String(b.mac || "") + "' is not a MAC address. Use the form AA:BB:CC:DD:EE:FF.");
  if (String(b.op) === "remove") { await run(db, "DELETE FROM whitelist WHERE mac=?1", mac); await audit(db, who, "whitelistRemove", mac); return json({ ok: true }); }
  await run(db, "INSERT INTO whitelist(mac,note,created_at) VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET note=?2", mac, String(b.note || ""), nowIso());
  await audit(db, who, "whitelistAdd", mac);
  return json({ ok: true });
}

async function actImport(db, b, who) {
  // one-time migration helper: accepts the normalised dump produced by tools/export-old.gs
  const d = b.data || {}; const counts = {};
  const stmts = [];
  for (const [k, v] of Object.entries(d.settings || {})) stmts.push(db.prepare("INSERT OR REPLACE INTO settings(key,value) VALUES(?1,?2)").bind(k, String(v ?? "")));
  for (const p of d.plans || []) stmts.push(db.prepare("INSERT OR REPLACE INTO plans(plan_id,name,price,validity,rate_limit,shared_users,is_featured_on_login,active) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
    .bind(p.plan_id, p.name, Number(p.price) || 0, p.validity || "1d", p.rate_limit || "2M/5M", Number(p.shared_users) || 1, p.is_featured_on_login ? 1 : 0, p.active === false || p.active === 0 ? 0 : 1));
  for (const v of d.vouchers || []) stmts.push(db.prepare("INSERT OR IGNORE INTO vouchers(code,plan_id,status,used_by,batch,created_at,used_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
    .bind(v.code, v.plan_id, v.status || "new", v.used_by || null, v.batch || null, v.created_at || nowIso(), v.used_at || null, v.expires_at || null));
  for (const o of d.orders || []) stmts.push(db.prepare("INSERT OR IGNORE INTO orders(order_id,plan_id,id_type,identifier,phone,status,paid_via,reference,amount_paid,created_at,updated_at,paid_at,activated_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)")
    .bind(o.order_id, o.plan_id, o.id_type || "device", o.identifier, o.phone || "", o.status || "requested", o.paid_via || null, o.reference || null, o.amount_paid || null, o.created_at || nowIso(), o.updated_at || nowIso(), o.paid_at || null, o.activated_at || null, o.expires_at || null));
  for (const w of d.whitelist || []) stmts.push(db.prepare("INSERT OR IGNORE INTO whitelist(mac,note,created_at) VALUES(?1,?2,?3)").bind(w.mac, w.note || "", w.created_at || nowIso()));
  for (const x of d.banners || []) stmts.push(db.prepare("INSERT OR IGNORE INTO banners(id,image_url,link_url,sort) VALUES(?1,?2,?3,?4)").bind(x.id || randHex(4), x.image_url, x.link_url || "", Number(x.sort) || 0));
  for (let i = 0; i < stmts.length; i += 80) await db.batch(stmts.slice(i, i + 80));
  counts.statements = stmts.length;
  await audit(db, who, "importData", stmts.length + " rows");
  return json({ ok: true, counts });
}

async function actDiag(db, env) {
  const checks = [];
  try { await one(db, "SELECT 1 x"); checks.push({ name: "D1 database reachable", ok: true }); } catch (e) { checks.push({ name: "D1 database reachable", ok: false, note: String(e) }); }
  const s = await getSettings(db);
  checks.push({ name: "Settings seeded", ok: !!s.site_name });
  checks.push({ name: "OTP_SALT strong", ok: !!(env.OTP_SALT && env.OTP_SALT.length >= 8), note: "set a longer secret" });
  checks.push({ name: "ROUTER_TOKEN strong", ok: !!(env.ROUTER_TOKEN && env.ROUTER_TOKEN.length >= 16 && !env.ROUTER_TOKEN.startsWith("AKfy")), note: "generate 32+ random chars" });
  checks.push({ name: "Admin emails configured", ok: adminEmails(env).length > 0 });
  const rs = await one(db, "SELECT value FROM router_state WHERE key='last_seen'");
  const seen = rs ? +rs.value : 0;
  checks.push({ name: "Router syncing", ok: seen && nowMs() - seen < 180e3, note: seen ? "last seen " + new Date(seen).toISOString() : "never synced - install sx-sync on the Groove" });
  const gws = await q(db, "SELECT gateway,enabled,secret_key FROM gateways WHERE enabled=1");
  gws.forEach(g => checks.push({ name: g.gateway + " secret key saved", ok: !!(g.secret_key || (GW_ENV[g.gateway] && env[GW_ENV[g.gateway]])) }));
  checks.push({ name: "OTP delivery configured", ok: !!(env.RESEND_API_KEY || env.TELEGRAM_BOT_TOKEN), note: "until then codes print to wrangler tail / Logs" });
  checks.push({ name: "Telegram activity notifications", ok: !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID), note: "set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID secrets" });
  checks.push({ name: "SMS token configured", ok: !!String(s.sms_token || "").trim(), note: "admin > Payments > SMS section (SmartSMS Solutions API-x token)" });
  checks.push({ name: "Bank details for SMS requests", ok: !!String(s.bank_details || "").trim(), note: "admin > Branding and bank" });
  return json({ ok: true, checks });
}

// ---------------------------------------------------------------- router sync
function parseReport(text) {
  const users = [], active = [], bypass = [], stations = [], leases = []; let version = "", nline = "", sxver = "", sxtick = ""; let g = null;
  String(text || "").split("\n").forEach(line => {
    const p = line.trim().split(/\s+/);
    if (p[0] === "U" && p[1]) users.push(p[1]);
    else if (p[0] === "A" && p[1]) active.push({ user: p[1], mac: normMac(p[2]) || p[2] });
    else if (p[0] === "B" && p[1]) bypass.push(normMac(p[1]) || p[1]);
    else if (p[0] === "W" && p[1]) stations.push({ mac: normMac(p[1]) || p[1], signal: p[2] || "", uptime: p.slice(3).join(" ") });
    else if (p[0] === "L" && p[1]) leases.push({ mac: normMac(p[1]) || p[1], ip: p[2] || "", host: p.slice(3).join(" ") });
    else if (p[0] === "G" && p.length >= 3) g = { ssid: p.slice(1, -2).join(" "), freq: p[p.length - 2], psk: p[p.length - 1] === "true", at: nowIso() };
    else if (p[0] === "S") sxver = p[1] || "";
    else if (p[0] === "T") sxtick = p[1] || "";
    else if (p[0] === "V") version = p.slice(1).join(" ");
    else if (p[0] === "N") nline = p.slice(1).join(" ");
  });
  return { users, active, bypass, version, nline, sxver, sxtick, stations, leases, g };
}

async function routerSync(db, env0, req) {
  const url = new URL(req.url);
  const tok = url.searchParams.get("token") || req.headers.get("X-Router-Token") || "";
  const ctx = await resolveRouter(db, env0, tok);
  if (!ctx) return new Response("# bad or missing router token - the token in this URL must match this lodge's router token (main lodge: the ROUTER_TOKEN secret)\n", { status: 403, headers: { "Content-Type": "text/plain" } });
  // every beacon / download URL generated below carries THIS lodge's token
  const env = Object.assign({}, env0, { ROUTER_TOKEN: ctx.token });
  const K = k => k + ctx.sfx;                       // main lodge keeps the original state keys (no change for the live router)
  const inLodge = await lodgePlanFilter(db, ctx);
  const rep = parseReport(await req.text());
  const t = nowIso();
  await rsSet(db, K("last_seen"), String(nowMs()));
  await rsSet(db, K("version"), rep.version || "unknown");
  if (rep.sxver) await rsSet(db, K("sxver"), rep.sxver);
  if (rep.sxtick) await rsSet(db, K("sxtick"), rep.sxtick);
  await rsSet(db, K("active_sessions"), JSON.stringify(rep.active.map(a => ({ user: a.user, mac: a.mac, at: t }))));
  await rsSet(db, K("wifi_clients"), JSON.stringify({ stations: rep.stations, leases: rep.leases, at: t }));
  if (rep.g) await rsSet(db, K("wifi_info"), JSON.stringify(rep.g));

  const haveU = new Set(rep.users), haveB = new Set(rep.bypass);

  // 1. voucher first-login detection (active session seen) -> used
  for (const a of rep.active) {
    const v = await one(db, "SELECT * FROM vouchers WHERE code=?1 AND status='new'", a.user);
    if (v) {
      const plan = await one(db, "SELECT validity FROM plans WHERE plan_id=?1", v.plan_id);
      await run(db, "UPDATE vouchers SET status='used',used_by=?1,used_at=?2,expires_at=?3 WHERE code=?4", a.mac, t, addValidity(t, plan ? plan.validity : "1d"), v.code);
      await run(db, "INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'first_login',?3)", v.code, t, a.mac);
      await audit(db, "router", "voucherUsed", v.code + " by " + a.mac);
      notify(env, "\u{1F39F} Voucher " + v.code + " just logged in (" + a.mac + ")");
    }
    // usage history: track every device session per voucher
    const vc = await one(db, "SELECT code FROM vouchers WHERE code=?1", a.user);
    if (vc) await run(db, "INSERT INTO voucher_sessions(code,mac,first_seen,last_seen) VALUES(?1,?2,?3,?3) ON CONFLICT(code,mac) DO UPDATE SET last_seen=?3", vc.code, a.mac || "", t);
  }
  // expired sweep: used vouchers past their validity become 'expired' (exhausted)
  for (const v of await q(db, "SELECT code FROM vouchers WHERE status='used' AND expires_at IS NOT NULL AND expires_at<=?1", t)) {
    await run(db, "UPDATE vouchers SET status='expired' WHERE code=?1", v.code);
    await run(db, "INSERT INTO voucher_events(code,at,event,detail) VALUES(?1,?2,'expired','')", v.code, t);
  }
  // 2. approved orders present on router -> activated
  for (const name of rep.users) {
    const o = await one(db, "SELECT * FROM orders WHERE identifier=?1 AND status='approved'", name);
    if (o && inLodge(o.plan_id)) {
      const plan = await one(db, "SELECT validity FROM plans WHERE plan_id=?1", o.plan_id);
      await run(db, "UPDATE orders SET status='activated',activated_at=?1,expires_at=?2,updated_at=?1 WHERE order_id=?3", t, addValidity(t, plan ? plan.validity : "1d"), o.order_id);
      await audit(db, "router", "activated", o.order_id + " " + name);
      notify(env, "\u{1F7E2} Live on router: " + o.order_id + " (" + name + ")");
    }
  }
  // revoking orders whose router user is gone -> revoked
  for (const o of await q(db, "SELECT * FROM orders WHERE status='revoking'")) {
    if (!inLodge(o.plan_id)) continue;
    if (!haveU.has(o.identifier)) { await run(db, "UPDATE orders SET status='revoked',updated_at=?1 WHERE order_id=?2", t, o.order_id); await audit(db, "router", "revoked", o.order_id); notify(env, "\u26D4 Revoked on router: " + o.order_id + " (" + o.identifier + ")"); }
  }

  // 3. desired state
  const desired = new Map(); // name -> {pw, plan, expires, mac}
  const plans = await q(db, "SELECT * FROM plans");
  const planById = {}; plans.forEach(p => planById[p.plan_id] = p);

  for (const v of await q(db, "SELECT * FROM vouchers WHERE status='new'")) {
    if (!inLodge(v.plan_id) || (v.router_id && v.router_id !== ctx.rid)) continue;
    desired.set(v.code, { pw: v.code, plan: v.plan_id, expires: "", mac: null, src: "v:" + v.code });
  }
  for (const v of await q(db, "SELECT * FROM vouchers WHERE status='used'")) {
    if (!inLodge(v.plan_id) || (v.router_id && v.router_id !== ctx.rid)) continue;
    if (haveU.has(v.code) && (!v.expires_at || v.expires_at > t)) desired.set(v.code, { pw: v.code, plan: v.plan_id, expires: v.expires_at || "", mac: null, src: "v:" + v.code });
  }
  for (const o of await q(db, "SELECT * FROM orders WHERE status IN ('approved','activated') ORDER BY created_at")) {
    if (!inLodge(o.plan_id)) continue;
    if (o.expires_at && o.expires_at <= t) continue;
    let pw = o.identifier;
    if (o.id_type === "account") {
      const acc = await one(db, "SELECT pass_enc FROM accounts WHERE username=?1", o.identifier);
      if (!acc) continue;
      pw = await decPass(env, acc.pass_enc); if (pw == null) continue;
    }
    const expires = o.status === "approved" ? addValidity(t, planById[o.plan_id] ? planById[o.plan_id].validity : "1d") : (o.expires_at || "");
    desired.set(o.identifier, { pw, plan: o.plan_id, expires, mac: o.id_type === "mac" ? o.identifier : null, src: o.order_id });
  }

  const provRow = await rsGet(db, K("prov"));
  let provRaw = {}; try { provRaw = JSON.parse(provRow ? provRow.value : "{}"); } catch { provRaw = {}; }
  const prov = {}; for (const [k, v] of Object.entries(provRaw)) prov[k] = (v && typeof v === "object") ? v : { c: null, e: String(v || "") };
  const newProv = {};

  // 4. build RSC
  const missingEarly = [...desired.keys()].filter(n => !haveU.has(n));
  const apiBase = env.PUBLIC_ORIGIN || "https://cesspro-wifi.cesspronet-wifi.workers.dev";
  const out = ["# Cesspronet sync generated " + t + " (router " + (rep.version || "?") + ") - do not edit",
    "# self-update: version-gated - only pushed when the router's script reports an older S version"];
  const beaconRaw = (m) => '/tool fetch url="' + apiBase + '/router/diag?token=' + env.ROUTER_TOKEN + '&m=' + m + '" http-method=post http-data="b" output=none as-value';
  const beacon = (m) => ':do { ' + beaconRaw(m) + ' } on-error={ }';
  const guarded = (cmd, tag) => ':do { ' + cmd + '; ' + beaconRaw("OK-" + tag) + ' } on-error={ ' + beaconRaw("ERR-" + tag) + ' }';
  const beaconRawDyn = (expr) => '/tool fetch url=("' + apiBase + '/router/diag?token=' + env.ROUTER_TOKEN + '&m=" . (' + expr + ')) http-method=post http-data="b" output=none as-value';
  const beaconRawBody = (expr) => '/tool fetch url="' + apiBase + '/router/diag?token=' + env.ROUTER_TOKEN + '" http-method=post http-data=(' + expr + ') output=none as-value';
  const dynEarly = (expr) => ':do { ' + beaconRawDyn(expr) + ' } on-error={ }';
  if (rep.sxver !== SX_VERSION) {
    out.push(beacon("ck-selfupdate"));
    out.push(
      '/file remove [find where name="sx-sync-new.rsc"]',
      ':do { /tool fetch url="' + apiBase + '/router/files/sx-sync.rsc?token=' + env.ROUTER_TOKEN + '" dst-path="sx-sync-new.rsc" as-value } on-error={ ' + beaconRaw("ERR-selfupdate-fetch") + ' }',
      guarded('/system script set [find where name="sx-sync"] source=[/file get [find where name="sx-sync-new.rsc"] contents]', "selfupdate"));
  }
  // portal page refresh: worker-gated by PORTAL_GEN (router globals are unreliable on this build)
  const pgRow = await rsGet(db, K("portal_gen"));
  // monotonic: a lagging edge running an older deploy must never re-push (and rewind) an older gen
  if ((pgRow ? Number(pgRow.value) || 0 : 0) < Number(PORTAL_GEN)) {
    // NOTE: on this router /file entries carry the "flash/" prefix; a bare dst-path creates a
    // phantom entry that the hotspot web server never serves. Always target flash/hotspot/<file>.
    for (const f of PORTAL_FILES) {
      out.push(':do { /file remove [find where name="flash/hotspot/' + f + '"] } on-error={ }');
      out.push(':do { /tool fetch url="' + apiBase + '/router/files/' + f + '?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/' + f + '" as-value } on-error={ ' + beaconRaw("ERR-page-" + encodeURIComponent(f)) + ' }');
    }
    out.push(dynEarly('"PORTALSZ-login-" . [/file get [find where name="flash/hotspot/login.html"] size] . "-alogin-" . [/file get [find where name="flash/hotspot/alogin.html"] size] . "-error-" . [/file get [find where name="flash/hotspot/error.html"] size] . "-logout-" . [/file get [find where name="flash/hotspot/logout.html"] size] . "-redirect-" . [/file get [find where name="flash/hotspot/redirect.html"] size] . "-status-" . [/file get [find where name="flash/hotspot/status.html"] size] . "-css-" . [/file get [find where name="flash/hotspot/sx.css"] size]'));
    await rsSet(db, K("portal_gen"), PORTAL_GEN);
  }
  if (missingEarly.length) {
    // state + license read-back FIRST, before anything can abort the import
    out.push(':do { ' + beaconRawDyn('"lic-" . [/system license get level] . " board-" . [/system resource get board-name] . " nusers-" . [/ip hotspot user print count-only] . " nprof-" . [/ip hotspot user profile print count-only]') + ' } on-error={ }');
    out.push(':local la ""');
    out.push(':foreach i in=[/log find] do={ :if ([:len $la] < 700) do={ :set $la (([/log get $i topics] . ": " . [/log get $i message] . " << ") . $la) } }');
    out.push(':do { ' + beaconRawBody('"LOGTAIL: " . $la') + ' } on-error={ }');
  }
  // queued one-shot admin commands (force logouts etc.)
  const pcRow = await rsGet(db, K("pending_cmds"));
  let pc = []; try { pc = JSON.parse(pcRow ? pcRow.value : "[]"); } catch { pc = []; }
  if (Array.isArray(pc) && pc.length) {
    out.push("# queued admin commands");
    pc.forEach(c => out.push(':do { ' + c + ' } on-error={ }'));
    await run(db, "DELETE FROM router_state WHERE key=?1", K("pending_cmds"));
  }
  const neededProfiles = new Set();
  desired.forEach(d => neededProfiles.add(d.plan));
  for (const pid of neededProfiles) {
    const p = planById[pid]; if (!p) continue;
    const pn = profileName(pid);
    // NOTE: this RouterOS build rejects some properties on profile add (comment= hard-errors, verified by
    // probes) - so: minimal add, then per-property fault-tolerant sets; unsupported ones are skipped silently
    out.push(':do { /ip hotspot user profile add name="' + pn + '" } on-error={ }');
    out.push(':do { /ip hotspot user profile set [find where name="' + pn + '"] rate-limit="' + esc(p.rate_limit) + '" } on-error={ }');
    out.push(':do { /ip hotspot user profile set [find where name="' + pn + '"] shared-users=' + (p.shared_users || 1) + " } on-error={ }");
    out.push(':do { /ip hotspot user profile set [find where name="' + pn + '"] login-by=cookie,mac,http-pap } on-error={ }');
    out.push(dynEarly('"profexists-' + pn + '-" . [:len [/ip hotspot user profile find where name="' + pn + '"]]'));
  }
  out.push(beacon("ck-profiles"));
  for (const [name, d] of desired) {
    const pn = profileName(d.plan);
    const p = planById[d.plan];
    const lim = p ? p.validity : "1d";
    const reset = haveU.has(name) && prov[name] && prov[name].c !== d.src;
    // NOTE: menu commands inside :if/:foreach do={ } are silently dropped by this firmware's
    // import parser (verified by probes) - only bare commands inside :do/on-error execute.
    if (reset) out.push(':do { /ip hotspot user remove [find where name="' + esc(name) + '"] } on-error={ }  # renewal reset');
    if (!haveU.has(name) || reset) {
      // adopt same-name users that lack the sx tag (invisible to the report otherwise)
      out.push(':do { /ip hotspot user set [find where name="' + esc(name) + '" and comment!="sx"] comment="sx" profile="' + pn + '" limit-uptime=' + lim + (d.mac ? ' mac-address="' + esc(d.mac) + '"' : "") + ' password="' + esc(d.pw) + '" } on-error={ }');
      out.push(':do { /ip hotspot user add name="' + esc(name) + '" password="' + esc(d.pw) + '" profile="' + pn + '" limit-uptime=' + lim + (d.mac ? ' mac-address="' + esc(d.mac) + '"' : "") + ' comment="sx" } on-error={ ' + beaconRaw("ERR-uadd-" + encodeURIComponent(name)) + ' }');
    }
    newProv[name] = { c: d.src, e: d.expires || "" };
    if (reset && prov[name]) prov[name] = newProv[name];
  }
  out.push(beacon("ck-users"));
  for (const name of rep.users) {
    if (!desired.has(name) && !name.startsWith("DIAG")) out.push(':do { /ip hotspot user remove [find where name="' + esc(name) + '"] } on-error={ }');
  }
  // whitelist -> hotspot ip-binding bypassed
  const wl = ctx.id === DEFAULT_LODGE ? await q(db, "SELECT mac FROM whitelist") : [];   // whitelist belongs to the main router
  const wantB = new Set(wl.map(w => w.mac));
  for (const mac of wantB) if (!haveB.has(mac)) out.push(':do { /ip hotspot ip-binding add mac-address="' + mac + '" type=bypassed comment="sx" } on-error={ }');
  for (const mac of rep.bypass) if (!wantB.has(mac)) out.push(':do { /ip hotspot ip-binding remove [find where comment="sx" and mac-address="' + mac + '"] } on-error={ }');

  // state read-back probes while any desired user is missing on the router
  const missing = missingEarly;
  if (missing.length) {
    const dyn = (expr) => ':do { ' + beaconRawDyn(expr) + ' } on-error={ }';
    out.push(':local pn2 ""');
    out.push(':foreach i in=[/ip hotspot user profile find] do={ :set $pn2 ($pn2 . [/ip hotspot user profile get $i name] . ",") }');
    out.push(dyn('"profs-" . $pn2'));
    out.push(dyn('"usercount-" . [/ip hotspot user print count-only]'));
  } else {
    // healthy: clean up every diagnostic artifact
    for (const name of rep.users) if (name.startsWith("DIAG")) out.push(':do { /ip hotspot user remove [find where name="' + esc(name) + '"] } on-error={ }');
    out.push(':do { /ip hotspot user profile remove [find where name~"sx_p"] } on-error={ }');
    out.push(':do { /ip hotspot user profile remove [find where name="sx_diag"] } on-error={ }');
    out.push(':do { /ip hotspot user profile remove [find where name~"sx_t"] } on-error={ }');
  }
  out.push(beacon("ck-end"));

  await rsSet(db, K("prov"), JSON.stringify(newProv));
  await rsSet(db, K("lastU"), JSON.stringify(rep.users));
  await rsSet(db, K("allU"), rep.nline || "");
  const rscText = out.join("\n") + "\n";
  await rsSet(db, K("pending_rsc"), rscText);
  await rsSet(db, K("counts"), JSON.stringify({ users: rep.users.length, active: rep.active.length, want: desired.size, at: t }));
  return new Response(rscText, { headers: { "Content-Type": "text/plain", ...CORS } });
}

// ---------------------------------------------------------------- lodges (one lodge = one router + its own plans, codes and contacts)
// The lodge "main" is the router that already exists: it keeps using the ROUTER_TOKEN secret and the original
// router_state keys, so nothing changes for it. Every extra lodge gets its own token and its own state keys.
const DEFAULT_LODGE = "main";
let LODGE_READY = false;
async function addCol(db, table, col, def) {
  const cols = await q(db, "PRAGMA table_info(" + table + ")");
  if (cols.some(c => c.name === col)) return;
  try { await db.prepare("ALTER TABLE " + table + " ADD COLUMN " + col + " " + def).run(); } catch (e) { /* another request added it first */ }
}
async function ensureLodges(db) {
  if (LODGE_READY) return;
  await db.prepare("CREATE TABLE IF NOT EXISTS lodges (id TEXT PRIMARY KEY, name TEXT NOT NULL, router_token TEXT NOT NULL DEFAULT '', support_phone TEXT NOT NULL DEFAULT '', whatsapp_phone TEXT NOT NULL DEFAULT '', bank_details TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, sort INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)").run();
  await addCol(db, "plans", "lodge_id", "TEXT NOT NULL DEFAULT 'main'");
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_plans_lodge ON plans(lodge_id)").run();
  const have = await one(db, "SELECT 1 x FROM lodges WHERE id=?1", DEFAULT_LODGE);
  if (!have) {
    const s = await getSettings(db);
    await run(db, "INSERT OR IGNORE INTO lodges(id,name,support_phone,whatsapp_phone,bank_details,created_at) VALUES(?1,?2,'','','',?3)", DEFAULT_LODGE, String(s.site_name || "Main lodge").slice(0, 60), nowIso());
  }
  await ensureAccounts(db);
  await ensureRouters(db);
  LODGE_READY = true;
}
async function normLodge(db, v) {
  v = String(v || "").trim().toLowerCase();
  if (v && v !== DEFAULT_LODGE) { const l = await one(db, "SELECT id FROM lodges WHERE id=?1 AND active=1", v); if (l) return l.id; }
  return DEFAULT_LODGE;
}
const rsGet = (db, key) => one(db, "SELECT value FROM router_state WHERE key=?1", key);
const rsSet = (db, key, val) => run(db, "INSERT INTO router_state(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2", key, val);

// which router is calling? main = the ROUTER_TOKEN secret, otherwise a lodge's own token
/* cess-routers v1 */
// A lodge can have several routers. The first one (the lodge's own token, or ROUTER_TOKEN for the main lodge) is the
// "primary" router and nothing changes for it. Extra routers live in the routers table, each with its own token and
// its own state keys ("@lodge~routerid"). Every router of a lodge gets all of that lodge's plans, customers and codes,
// so a code works on any of them. A code can optionally be tied to one router (router_id on code_stock / vouchers).
async function ensureRouters(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS routers (id TEXT PRIMARY KEY, lodge_id TEXT NOT NULL, name TEXT NOT NULL, token TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_routers_lodge ON routers(lodge_id)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS code_stock (code TEXT PRIMARY KEY, plan_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'available', batch TEXT, created_at TEXT NOT NULL, sold_at TEXT, sale_ref TEXT, buyer TEXT, amount INTEGER)").run();
  await addCol(db, "code_stock", "router_id", "TEXT NOT NULL DEFAULT ''");
  await addCol(db, "vouchers", "router_id", "TEXT NOT NULL DEFAULT ''");
}
// "" = any router of the lodge, "primary" = the lodge's first router, otherwise an extra router of THAT lodge. null = invalid.
async function pickRouterId(db, lodgeId, v) {
  v = String(v == null ? "" : v).trim().toLowerCase();
  if (!v || v === "all") return "";
  if (v === "primary") return "primary";
  await ensureLodges(db);
  const r = await one(db, "SELECT 1 x FROM routers WHERE id=?1 AND lodge_id=?2 AND active=1", v, String(lodgeId || DEFAULT_LODGE));
  return r ? v : null;
}
async function routerLabel(db, lodgeId, routerId) {
  if (!routerId) return "";
  const l = await one(db, "SELECT name FROM lodges WHERE id=?1", String(lodgeId || DEFAULT_LODGE));
  let rn = "Main router";
  if (routerId !== "primary") { const r = await one(db, "SELECT name FROM routers WHERE id=?1", routerId); rn = r ? r.name : ""; }
  return [l && l.name, rn].filter(Boolean).join(" - ");
}
async function actSaveRouter(db, env, b, who) {
  await ensureLodges(db);
  const op = String(b.op || "save"), r = b.router || {};
  const clean = (v, n) => String(v == null ? "" : v).replace(/\s+/g, " ").trim().slice(0, n);
  if (op === "add") {
    const lodge = String(r.lodge_id || "").trim().toLowerCase();
    if (!(await one(db, "SELECT 1 x FROM lodges WHERE id=?1", lodge))) return err("invalid_lodge", "That lodge does not exist.");
    const name = clean(r.name, 40);
    if (name.length < 2) return err("invalid_router", "Give the router a name (at least 2 characters), for example Block B.");
    const n = (await one(db, "SELECT COUNT(*) c FROM routers WHERE lodge_id=?1", lodge)).c;
    if (n >= 20) return err("invalid_router", "A lodge can have at most 20 extra routers.");
    let rid = "r" + randHex(4);
    for (let i = 0; i < 6 && await one(db, "SELECT 1 x FROM routers WHERE id=?1", rid); i++) rid = "r" + randHex(4);
    await run(db, "INSERT INTO routers(id,lodge_id,name,token,active,created_at) VALUES(?1,?2,?3,?4,1,?5)", rid, lodge, name, randHex(24), nowIso());
    await audit(db, who, "addRouter", lodge + "/" + rid + " " + name);
    return json({ ok: true, id: rid });
  }
  const id = String(r.id || "").trim().toLowerCase();
  const row = await one(db, "SELECT * FROM routers WHERE id=?1", id);
  if (!row) return err("not_found", "That router does not exist. The first router of a lodge is managed from the lodge itself.");
  if (op === "save") {
    const name = r.name == null ? row.name : clean(r.name, 40);
    if (name.length < 2) return err("invalid_router", "Give the router a name (at least 2 characters).");
    const active = r.active == null ? row.active : (r.active ? 1 : 0);
    await run(db, "UPDATE routers SET name=?1,active=?2 WHERE id=?3", name, active, id);
    await audit(db, who, "saveRouter", row.lodge_id + "/" + id + " " + name + (active ? "" : " (off)"));
    return json({ ok: true });
  }
  if (op === "regen") {
    await run(db, "UPDATE routers SET token=?1 WHERE id=?2", randHex(24), id);
    await audit(db, who, "routerNewToken", row.lodge_id + "/" + id);
    return json({ ok: true });
  }
  if (op === "delete") {
    await run(db, "DELETE FROM routers WHERE id=?1", id);
    await run(db, "DELETE FROM router_state WHERE key LIKE ?1", "%@" + row.lodge_id + "~" + id);
    await run(db, "UPDATE code_stock SET router_id='' WHERE router_id=?1", id);   // codes tied to it become usable on any router of the lodge
    await run(db, "UPDATE vouchers SET router_id='' WHERE router_id=?1", id);
    await audit(db, who, "deleteRouter", row.lodge_id + "/" + id + " " + row.name);
    return json({ ok: true });
  }
  return err("bad_op", "Unsupported router operation '" + op + "'.");
}
async function resolveRouter(db, env, tok) {
  tok = String(tok || "");
  if (!tok) return null;
  if (env.ROUTER_TOKEN && safeEq(tok, env.ROUTER_TOKEN)) return { id: DEFAULT_LODGE, main: true, sfx: "", token: env.ROUTER_TOKEN, rid: "primary" };
  await ensureLodges(db);
  for (const l of await q(db, "SELECT id,router_token FROM lodges WHERE active=1 AND router_token!=''")) {
    if (safeEq(tok, l.router_token)) return { id: l.id, main: false, sfx: "@" + l.id, token: l.router_token, rid: "primary" };
  }
  for (const r of await q(db, "SELECT r.id,r.lodge_id,r.token FROM routers r JOIN lodges l ON l.id=r.lodge_id WHERE r.active=1 AND l.active=1")) {
    if (safeEq(tok, r.token)) return { id: r.lodge_id, main: false, sfx: "@" + r.lodge_id + "~" + r.id, token: r.token, rid: r.id };
  }
  return null;
}
// plans that belong to the calling router (main also keeps plans that no longer exist, exactly as before)
async function lodgePlanFilter(db, ctx) {
  await ensureLodges(db);
  if (ctx.id === DEFAULT_LODGE) {
    const other = new Set((await q(db, "SELECT plan_id FROM plans WHERE lodge_id!='main'")).map(r => r.plan_id));
    return pid => !other.has(pid);
  }
  const mine = new Set((await q(db, "SELECT plan_id FROM plans WHERE lodge_id=?1", ctx.id)).map(r => r.plan_id));
  return pid => mine.has(pid);
}

async function lodgeOverview(db, env) {
  await ensureLodges(db);
  await ensureStock(db);
  const base = String(env.PUBLIC_ORIGIN || "").replace(/\/+$/, "");
  const cmd = tok => tok && base ? '/tool fetch url="' + base + "/router/setup?token=" + tok + '" dst-path=sxboot.rsc; /import file-name=sxboot.rsc' : "";
  const live = async sfx => {
    const ls = await rsGet(db, "last_seen" + sfx), last = ls ? +ls.value : 0;
    let sessions = 0; try { sessions = (JSON.parse((await rsGet(db, "active_sessions" + sfx))?.value || "[]") || []).length; } catch { sessions = 0; }
    return { last, sessions, online: !!(last && nowMs() - last < 180e3), last_seen: last ? new Date(last).toISOString() : null };
  };
  const extra = await q(db, "SELECT * FROM routers ORDER BY created_at, id");
  const out = [];
  for (const l of await q(db, "SELECT * FROM lodges ORDER BY sort,created_at")) {
    const stockFor = async rid => (await one(db, "SELECT COUNT(*) c FROM code_stock s JOIN plans p ON p.plan_id=s.plan_id WHERE p.lodge_id=?1 AND s.status='available' AND (s.router_id='' OR s.router_id=?2)", l.id, rid)).c;
    const stock = (await one(db, "SELECT COUNT(*) c FROM code_stock s JOIN plans p ON p.plan_id=s.plan_id WHERE p.lodge_id=?1 AND s.status='available'", l.id)).c;
    const plans = (await one(db, "SELECT COUNT(*) c FROM plans WHERE lodge_id=?1", l.id)).c;
    const customers = (await one(db, "SELECT COUNT(*) c FROM users WHERE role='customer' AND lodge_id=?1", l.id)).c;
    const token = l.id === DEFAULT_LODGE ? env.ROUTER_TOKEN : l.router_token;
    const p0 = await live(l.id === DEFAULT_LODGE ? "" : "@" + l.id);
    const routers = [{ id: "primary", name: "Main router", primary: true, active: true, online: p0.online, last_seen: p0.last_seen, sessions: p0.sessions, stock: await stockFor("primary"), install_cmd: cmd(token) }];
    let anyOnline = p0.online, sessions = p0.sessions, lastMax = p0.last;
    for (const r of extra.filter(x => x.lodge_id === l.id)) {
      const v = await live("@" + l.id + "~" + r.id);
      routers.push({ id: r.id, name: r.name, primary: false, active: !!r.active, online: v.online, last_seen: v.last_seen, sessions: v.sessions, stock: await stockFor(r.id), install_cmd: cmd(r.token) });
      if (r.active) { anyOnline = anyOnline || v.online; sessions += v.sessions; lastMax = Math.max(lastMax, v.last); }
    }
    out.push({ id: l.id, name: l.name, address: l.address, support_phone: l.support_phone, whatsapp_phone: l.whatsapp_phone, bank_details: l.bank_details,
      active: !!l.active, main: l.id === DEFAULT_LODGE, online: anyOnline, last_seen: lastMax ? new Date(lastMax).toISOString() : null,
      sessions, stock, plans, customers, install_cmd: cmd(token), routers });
  }
  return out;
}

async function actSaveLodge(db, env, b, who) {
  await ensureLodges(db);
  const op = String(b.op || "save"), l = b.lodge || {};
  let id = String(l.id || "").trim().toLowerCase();
  if (op === "delete") {
    if (id === DEFAULT_LODGE) return err("bad_op", "The main lodge cannot be deleted. You can rename it or switch its router off by leaving it unused.");
    const n = (await one(db, "SELECT COUNT(*) c FROM plans WHERE lodge_id=?1", id)).c;
    if (n) return err("bad_op", "This lodge still has " + n + " plan(s). Move or delete those plans first (Plans tab).");
    await run(db, "DELETE FROM lodges WHERE id=?1", id);
    await run(db, "DELETE FROM router_state WHERE key LIKE ?1", "%@" + id);
    await run(db, "DELETE FROM router_state WHERE key LIKE ?1", "%@" + id + "~%");
    await run(db, "DELETE FROM routers WHERE lodge_id=?1", id);
    await audit(db, who, "deleteLodge", id);
    return json({ ok: true });
  }
  if (op === "regen") {
    if (id === DEFAULT_LODGE) return err("bad_op", "The main lodge uses the ROUTER_TOKEN secret, so its token is changed with wrangler, not here.");
    if (!(await one(db, "SELECT 1 x FROM lodges WHERE id=?1", id))) return err("not_found", "That lodge does not exist.");
    await run(db, "UPDATE lodges SET router_token=?1 WHERE id=?2", randHex(24), id);
    await audit(db, who, "lodgeNewToken", id);
    return json({ ok: true });
  }
  if (op !== "save") return err("bad_op", "Unsupported lodge operation '" + op + "'.");
  const name = String(l.name || "").replace(/\s+/g, " ").trim().slice(0, 60);
  if (name.length < 2) return err("invalid_lodge", "Give the lodge a name (at least 2 characters).");
  if (!id) id = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24);
  if (!/^[a-z0-9][a-z0-9-]{1,23}$/.test(id)) return err("invalid_lodge", "Lodge ID must be 2-24 characters: lowercase letters, numbers or dashes.");
  const clean = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
  const exists = await one(db, "SELECT 1 x FROM lodges WHERE id=?1", id);
  const active = id === DEFAULT_LODGE ? 1 : (l.active === false || l.active === 0 ? 0 : 1);
  if (exists) {
    await run(db, "UPDATE lodges SET name=?1,address=?2,support_phone=?3,whatsapp_phone=?4,bank_details=?5,active=?6,sort=?7 WHERE id=?8",
      name, clean(l.address, 160), clean(l.support_phone, 20), clean(l.whatsapp_phone, 20), clean(l.bank_details, 600), active, Math.round(Number(l.sort) || 0), id);
  } else {
    await run(db, "INSERT INTO lodges(id,name,router_token,support_phone,whatsapp_phone,bank_details,address,active,sort,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
      id, name, randHex(24), clean(l.support_phone, 20), clean(l.whatsapp_phone, 20), clean(l.bank_details, 600), clean(l.address, 160), active, Math.round(Number(l.sort) || 0), nowIso());
  }
  await audit(db, who, exists ? "saveLodge" : "createLodge", id);
  return json({ ok: true, id });
}

// ---------------------------------------------------------------- router
const ACCT_LIB = { json, err, one, run, q, sha256, randHex, safeEq, adminEmails, audit, nowMs, nowIso, notify, sendSms };
const app = {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const path = url.pathname.replace(/\/+$/, "") || "/";
  /* cess-lock v1 */
  // SITE LOCK. Set the secret SITE_LOCK to close the whole site; delete it to open it again (no deploy needed).
  //   SITE_LOCK=1    every page and API answers 503; router sync and payment webhooks keep working (they need a token or signature)
  //   SITE_LOCK=all  those are closed too
  // Optional SITE_LOCK_KEY (12+ characters): open /__unlock?k=KEY once in a browser to keep using the site yourself while it is closed.
  {
    const lock = String(env.SITE_LOCK || "").trim();
    if (lock && !/^(0|off|false|no)$/i.test(lock)) {
      const machine = path.startsWith("/router/") || path.startsWith("/webhooks/");
      let pass = machine && !/^all$/i.test(lock);
      const key = String(env.SITE_LOCK_KEY || "");
      if (!pass && key.length >= 12) {
        const proof = await sha256("sxlock|" + key);
        if (path === "/__unlock" && safeEq(String(url.searchParams.get("k") || ""), key))
          return new Response(null, { status: 302, headers: { Location: "/", "Set-Cookie": "sxlock=" + proof + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800", "Cache-Control": "no-store" } });
        const m = /(?:^|;\s*)sxlock=([0-9a-f]{64})/.exec(req.headers.get("Cookie") || "");
        if (m && safeEq(m[1], proof)) pass = true;
      }
      if (!pass) return new Response("Temporarily unavailable.", { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", "Retry-After": "3600", "X-Robots-Tag": "noindex, nofollow" } });
    }
  }

    try {
      if (path === "/webhooks/paystack" && req.method === "POST") return await handlePaystackWebhook(env.DB, env, req);
      if (path === "/webhooks/flutterwave" && req.method === "POST") return await handleFlutterwaveWebhook(env.DB, env, req);
      if (path === "/router/files/" || path.startsWith("/router/files/")) {
        // token-gated file delivery THROUGH the worker (immune to edge asset propagation lag)
        const rc = await resolveRouter(env.DB, env, url.searchParams.get("token"));
        if (!rc) return new Response("bad token\n", { status: 403, headers: { "Content-Type": "text/plain" } });
        const name = decodeURIComponent(path.split("/").slice(3).join("/") || url.searchParams.get("name") || "");
        const map = {
          "login.html": "/hotspot/login.html", "alogin.html": "/hotspot/alogin.html", "error.html": "/hotspot/error.html",
          "logout.html": "/hotspot/logout.html", "redirect.html": "/hotspot/redirect.html", "status.html": "/hotspot/status.html",
          "sx.css": "/hotspot/sx.css", "sx-sync.rsc": "/mikrotik/sx-sync.rsc"
        };
        const ap = map[name];
        if (!ap) return new Response("unknown file\n", { status: 404, headers: { "Content-Type": "text/plain" } });
        const r = await env.ASSETS.fetch(new Request("https://assets.internal" + ap));
        if (!r.ok) return new Response("asset missing\n", { status: 404, headers: { "Content-Type": "text/plain" } });
        // octet-stream: stops Cloudflare edge from injecting the analytics beacon script into text/html,
        // which corrupted the router's on-flash copies (+367 bytes per page)
        if (!rc.main && (name === "login.html" || name === "error.html")) {
          // lodge routers: the portal page asks for THIS lodge's plans and keeps the lodge on every link to the website
          let html = await r.text();
          html = html.replace(/action=(getPlans|getSettings|getStockPlans)/g, "action=$1&lodge=" + rc.id)
            .replace(/\/(plans|checkout|buy-code)\.html\?/g, "/$1.html?lodge=" + rc.id + "&")
            .replace(/\/(plans|checkout|buy-code)\.html(["'])/g, "/$1.html?lodge=" + rc.id + "$2");
          return new Response(html, { headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-store", ...CORS } });
        }
        return new Response(r.body, { headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-store", ...CORS } });
      }
      if (path === "/router/diag") {
        // checkpoint beacons from the imported RSC on the router
        const rc = await resolveRouter(env.DB, env, url.searchParams.get("token"));
        if (!rc) return new Response("bad token", { status: 403 });
        const m = (url.searchParams.get("m") || "").slice(0, 900) || ((await req.text()) || "?").slice(0, 900);
        const prevRow = await rsGet(env.DB, "rdiag" + rc.sfx);
        let arr = []; try { arr = JSON.parse(prevRow ? prevRow.value : "[]"); } catch { arr = []; }
        if (!Array.isArray(arr)) arr = [];
        arr.push({ m, at: new Date().toISOString().slice(11, 19) });
        if (arr.length > 40) arr = arr.slice(-40);
        await rsSet(env.DB, "rdiag" + rc.sfx, JSON.stringify(arr));
        return new Response("ok");
      }
      if (path === "/router/commands") {
        // download channel: returns the RSC computed for the last received report
        const rc = await resolveRouter(env.DB, env, url.searchParams.get("token"));
        if (!rc) return new Response("# bad or missing router token - the token in this URL must match this lodge's router token\n", { status: 403, headers: { "Content-Type": "text/plain" } });
        const row = await rsGet(env.DB, "pending_rsc" + rc.sfx);
        return new Response(row ? row.value : "# no commands yet\n", { headers: { "Content-Type": "text/plain", "Cache-Control": "no-store", ...CORS } });
      }
      if (path === "/router/setup") {
        const rc = await resolveRouter(env.DB, env, url.searchParams.get("token"));
        return await routerSetup(rc ? Object.assign({}, env, { ROUTER_TOKEN: rc.token }) : env, url);
      }
      if (path === "/router/bootstrap") {
        // one-time installer: token-gated RSC that pulls pages + sync script from this Worker
        const rc = await resolveRouter(env.DB, env, url.searchParams.get("token"));
        if (!rc) return new Response("# bad or missing router token - the token in this URL must match this lodge's router token\n", { status: 403, headers: { "Content-Type": "text/plain" } });
        env = Object.assign({}, env, { ROUTER_TOKEN: rc.token });
        const api = env.PUBLIC_ORIGIN || "https://cesspro-wifi.cesspronet-wifi.workers.dev";
        const host = new URL(api).host;
        const rsc = [
          "# Cesspronet clean-slate installer v3 - generated " + nowIso(),
          "# 1) remove any previous sx objects",
          '/system scheduler remove [find where name="sx-sync"]',
          '/system script remove [find where name="sx-config"]',
          '/system script remove [find where name="sx-sync"]',
          '/ip hotspot walled-garden remove [find where comment="sx"]',
          ':foreach f in={sxboot.rsc;sxcmd.rsc;sxrep.txt;sx-sync.rsc;sx-sync-new.rsc;t1.txt;t2.txt;t3.txt;t4.txt;t5.txt;t6.txt;hotspot/t6.html;flash/hotspot/login.html;flash/hotspot/alogin.html;flash/hotspot/error.html;flash/hotspot/logout.html;flash/hotspot/redirect.html;flash/hotspot/status.html;flash/hotspot/sx.css} do={ /file remove [find where name=$f] }',
          "# 2) globals",
          ':global sxApi "' + api + '"',
          ':global sxTok "' + env.ROUTER_TOKEN + '"',
          ':global sxTick 0',
          ':global sxBusy "0"',
          ':global sxBusyTick 0',
          "# 3) sx-config script",
          '/system script add name="sx-config" source=":global sxApi \\"' + api + '\\"\\n:global sxTok \\"' + env.ROUTER_TOKEN + '\\"\\n:global sxTick 0\\n:global sxBusy \\"0\\"\\n:global sxBusyTick 0"',
          "# 4) fresh sync script (v7 fetch semantics)",
          ':do { /tool fetch url="' + api + '/router/files/sx-sync.rsc?token=' + env.ROUTER_TOKEN + '" dst-path="sx-sync-new.rsc" as-value; :log info "sx-bootstrap: got sx-sync" } on-error={ :log error "sx-bootstrap: FAILED sx-sync.rsc" }',
          '/system script add name="sx-sync" source=[/file get [find where name="sx-sync-new.rsc"] contents]',
          "# 5) scheduler",
          '/system scheduler add name="sx-sync" interval=25s start-time=startup on-event="/system script run sx-config\\n/system script run sx-sync"',
          "# 6) walled garden (deduped)",
          '/ip hotspot walled-garden add dst-host="' + host + '" comment="sx"',
          '/ip hotspot walled-garden add dst-host="js.paystack.co" comment="sx"',
          '/ip hotspot walled-garden add dst-host="api.paystack.co" comment="sx"',
          '/ip hotspot walled-garden add dst-host="checkout.flutterwave.com" comment="sx"',
          '/ip hotspot walled-garden add dst-host="api.flutterwave.com" comment="sx"',
          '/ip hotspot walled-garden add dst-host="wa.me" comment="sx"',
          "# 7) captive-portal pages (literal lines, no loops)",
          ':do { /tool fetch url="' + api + '/router/files/login.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/login.html" as-value; :log info "sx-bootstrap: got login.html" } on-error={ :log error "sx-bootstrap: FAILED login.html" }',
          ':do { /tool fetch url="' + api + '/router/files/alogin.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/alogin.html" as-value; :log info "sx-bootstrap: got alogin.html" } on-error={ :log error "sx-bootstrap: FAILED alogin.html" }',
          ':do { /tool fetch url="' + api + '/router/files/error.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/error.html" as-value; :log info "sx-bootstrap: got error.html" } on-error={ :log error "sx-bootstrap: FAILED error.html" }',
          ':do { /tool fetch url="' + api + '/router/files/logout.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/logout.html" as-value; :log info "sx-bootstrap: got logout.html" } on-error={ :log error "sx-bootstrap: FAILED logout.html" }',
          ':do { /tool fetch url="' + api + '/router/files/redirect.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/redirect.html" as-value; :log info "sx-bootstrap: got redirect.html" } on-error={ :log error "sx-bootstrap: FAILED redirect.html" }',
          ':do { /tool fetch url="' + api + '/router/files/status.html?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/status.html" as-value; :log info "sx-bootstrap: got status.html" } on-error={ :log error "sx-bootstrap: FAILED status.html" }',
          ':do { /tool fetch url="' + api + '/router/files/sx.css?token=' + env.ROUTER_TOKEN + '" dst-path="flash/hotspot/sx.css" as-value; :log info "sx-bootstrap: got sx.css" } on-error={ :log error "sx-bootstrap: FAILED sx.css" }',
          "# 7b) PCQ per-address fairness (heavy users cannot hog a congested link;",
          "#     per-user speed caps still come from the hotspot profiles)",
          ':do { /queue type add name=sx-pcq-down kind=pcq pcq-classifier=dst-address } on-error={ }',
          ':do { /queue type add name=sx-pcq-up kind=pcq pcq-classifier=src-address } on-error={ }',
          ':do { /queue tree add parent=wlan1 name=sx-fair-down queue=sx-pcq-down } on-error={ }',
          ':do { /queue tree add parent=ether1 name=sx-fair-up queue=sx-pcq-up } on-error={ }',
          "# 8) first run",
          "/system script run sx-config",
          "/system script run sx-sync",
          ':log info "sx-bootstrap: done"',
          ""
        ].join("\n");
        return new Response(rsc, { headers: { "Content-Type": "text/plain", ...CORS } });
      }
      if (path === "/router/sync" && req.method === "POST") return await routerSync(env.DB, env, req);
      if (path === "/healthz") return json({ ok: true, ts: nowIso() });

      const isApi = path === "/api" || path === "/";
      if (isApi) {
        await seed(env.DB);
        await ensureLodges(env.DB);
        if (req.method === "POST") {
          let b = {}; try { b = JSON.parse(await req.text() || "{}"); } catch (e) { return err("bad_json", "The request body was not valid JSON: " + String(e && e.message || e).slice(0, 120)); }
          const action = String(b.action || "");
          // public
          await attachUser(ACCT_LIB, env, req, url, b);
          { const acct = await accountRoute(action, { env, b, lib: ACCT_LIB }); if (acct) return acct; }
          if (action === "createOrder") { if (limited(req, "order", 20, 60000)) return err("too_many_attempts", "Too many attempts. Wait a minute and try again.", 429); } if (action === "createOrder") return await actCreateOrder.call({ env }, env.DB, b, env);
          if (action === "verifyPayment") return await actVerifyPayment(env.DB, env, b);
          if (action === "claimStockCode") { if (limited(req, "claim", 20, 60000)) return err("too_many_attempts", "Too many attempts. Wait a minute and try again.", 429); const r = await deliverStock(env.DB, env, b.reference); await linkStockSale(ACCT_LIB, env.DB, b.__user, b.reference); return r; }
          if (action === "requestAccountSms") return await actRequestAccountSms(env.DB, env, b);
          if (action === "registerVoucherPhone") return await actRegisterVoucherPhone(env.DB, b);
          if (action === "registerDevicePhone") return await actRegisterDevicePhone(env.DB, b);
          if ((action === "sendOtp" || action === "verifyOtp") && limited(req, "adminotp", 12, 60000)) return err("too_many_attempts", "Too many attempts. Wait a minute and try again.", 429);
          if (action === "sendOtp") return await actSendOtp(env.DB, env, b);
          if (action === "verifyOtp") return await actVerifyOtp(env.DB, env, b);
          // admin
          if (/^admin|^update|^bulk|^revoke|^make|^save/.test(action)) {
            { const og = req.headers.get("origin"); if (og && og !== url.origin && og !== String(env.PUBLIC_ORIGIN || "")) return err("forbidden", "Admin actions are only accepted from the admin page itself.", 403); }
            const who = await authAdmin(env.DB, env, b.token);
            if (!who) return err("unauthorized", "Your admin session is missing or expired. Sign in again with your email and code.");
            switch (action) {
              case "adminGetAll": return await actAdminGetAll(env.DB, env);
              case "adminDiag": return await actDiag(env.DB, env);
              case "adminRouterInfo": case "adminRouterSave": case "adminRouterAction": return await routerAdmin(action, env, b, who);
              case "updateOrder": return await actUpdateOrder(env.DB, env, b, who);
              case "bulkOrders": return await actBulkOrders(env.DB, env, who);
              case "revokeAccess": return await actRevoke(env.DB, env, b, who);
              case "makeVouchers": return await actMakeVouchers(env.DB, env, b, who);
              case "adminLogout": return await actAdminLogout(env.DB, env, b, who);
              case "adminTestSms": return await actAdminTestSms(env.DB, env, b, who);
              case "adminSmsBalance": return await actAdminSmsBalance(env.DB, env, b, who);
              case "adminWifiSet": return await actAdminWifiSet(env.DB, env, b, who);
              case "adminVoucherHistory": return await actAdminVoucherHistory(env.DB, b, who);
              case "updateVoucher": return await actUpdateVoucher(env.DB, b, who);
              case "updatePlan": return await actUpdatePlan(env.DB, b, who);
              case "saveGatewayKeys": return await actSaveGateways(env.DB, b, who);
              case "saveSettings": return await actSaveSettings(env.DB, b, who);
              case "updateBanners": return await actBanners(env.DB, b, who);
              case "updateWhitelist": return await actWhitelist(env.DB, b, who);
              case "importData": return await actImport(env.DB, b, who);
              case "adminStock": return await actAdminStock(env.DB);
              case "adminStockList": return await actAdminStockList(env.DB, b);
              case "saveStockCodes": return await actSaveStockCodes(env.DB, env, b, who);
              case "updateStockCode": return await actUpdateStockCode(env.DB, b, who);
              case "saveLodge": return await actSaveLodge(env.DB, env, b, who);
        case "saveRouter": return await actSaveRouter(env.DB, env, b, who);
              case "adminCustomers": return await adminCustomers(ACCT_LIB, env.DB, b);
              case "adminCustomerOp": return await adminCustomerOp(ACCT_LIB, env.DB, b, who);
              case "adminChanges": return await adminChanges(ACCT_LIB, env.DB, b);
              case "adminChangeDecide": return await adminChangeDecide(ACCT_LIB, env.DB, b, who);
            }
            return err("unknown_action", "Unknown admin action '" + action + "'. Hard-refresh the admin page (Ctrl+Shift+R) - it may be an old cached version.");
          }
          return err("unknown_action", "Unknown API action '" + action + "'.");
        }
        // GET
        const action = url.searchParams.get("action");
        if (!action && path === "/") return await env.ASSETS.fetch(new Request(new URL("/home.html", url)));
        if (!action) return err("unknown_action", "No action was requested. Use /api?action=getSettings, getPlans, getOrderStatus, getVoucherStatus or checkUsername.");
        if (action === "getSettings") return await actGetSettings(env.DB, env, url.searchParams.get("lodge"));
        if (action === "getLodges") return await actGetLodges(env.DB);
        if (action === "getPlans") return await actGetPlans(env.DB, url.searchParams.get("lodge"));
        if (action === "checkUsername") return await actCheckUsername(env.DB, url.searchParams.get("u"));
        if (action === "getOrderStatus") return await actOrderStatus(env.DB, url.searchParams.get("order_id"));
        if (action === "getVoucherStatus") return await actVoucherStatus(env.DB, url.searchParams.get("code"));
        if (action === "getStockPlans") return await actStockPlans(env.DB, url.searchParams.get("lodge"));
        if (action === "getMacHistory") return await actMacHistory(env.DB, url.searchParams.get("mac"));
        return err("unknown_action", "Unknown API action '" + action + "'. Available: getSettings, getPlans, checkUsername, getOrderStatus, getVoucherStatus.");
      }
      // static assets (admin.html, verify.html)
      return await env.ASSETS.fetch(req);
    } catch (e) {
      console.error("worker error", e && e.stack || e);
      return err("internal_error", "Server error while handling this request: " + String(e && e.message || e).slice(0, 200) + " (action: " + String((req.method === "POST" ? "(see logs)" : url.searchParams.get("action")) || "-") + ")", 500);
    }
  }
};

// ---------------------------------------------------------------- security headers on every response
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://js.paystack.co https://checkout.flutterwave.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "font-src 'self'",
  "media-src 'self'",
  "connect-src 'self' https://*.paystack.co https://*.paystack.com https://*.flutterwave.com",
  "frame-src https://*.paystack.com https://*.paystack.co https://*.flutterwave.com",
  "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"
].join("; ");
function secure(req, res) {
  const h = new Headers(res.headers), path = new URL(req.url).pathname, ct = h.get("content-type") || "";
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  h.set("Referrer-Policy", "strict-origin-when-cross-origin");
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(self)");
  h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  h.set("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  if (/^\/(api|router|webhooks|healthz)(\/|$)/.test(path) || path === "/") h.set("Cache-Control", "no-store");
  else if (/\.(woff2|mp4|jpg|png|svg)$/.test(path)) h.set("Cache-Control", "public, max-age=604800");
  else h.set("Cache-Control", "no-cache");           // pages/scripts revalidate every visit, so updates are instant
  if (ct.includes("text/html")) h.set("Content-Security-Policy", CSP);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}
export default {
  async fetch(req, env, ctx) {
    try { return secure(req, await app.fetch(req, env, ctx)); }
    catch (e) { return secure(req, json({ ok: false, error: "internal_error", message: "Server error." }, 500)); }
  }
};

// ============================================================================
// ITIMS Admin — IT Infrastructure Monitoring System (Admin Application, Step 1)
// Zero-dependency Node.js server: multi-company, PCs + DVR/NVR, QR registration,
// agent API for the future Windows agent, real-probe-only DVR integration.
// ============================================================================
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import os from "node:os";
import { execFile } from "node:child_process";
import net from "node:net";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || "admin").trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const PORT = parseInt(process.env.PORT || "3300", 10);
const HOST = process.env.HOST || "0.0.0.0";
const SESSION_TTL_H = parseInt(process.env.SESSION_TTL_HOURS || "12", 10);
const SWEEP_S = parseInt(process.env.SWEEP_SECONDS || "30", 10);

fs.mkdirSync(DATA_DIR, { recursive: true });
const file = (n) => path.join(DATA_DIR, n);
const now = () => Date.now();
const randomId = () => crypto.randomBytes(8).toString("hex");
const randomToken = () => crypto.randomBytes(24).toString("hex");

function readJson(name, fallback) {
  try { return JSON.parse(fs.readFileSync(file(name), "utf8")); } catch { return fallback; }
}
function writeJsonAtomic(name, obj) {
  const p = file(name), tmp = p + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj));
  fs.renameSync(tmp, p);
}
const persistTimers = {};
function persistSoon(name) {
  if (persistTimers[name]) return;
  persistTimers[name] = setTimeout(() => { persistTimers[name] = null; writeJsonAtomic(name, STORES[name]); }, 1200);
}

// ---------------------------------------------------------------- stores
const STORES = {
  "users.json": readJson("users.json", null),
  "companies.json": { companies: [] },
  "devices.json": { devices: [] },
  "events.json": [],
  "history.json": {},
  "activity.json": [],
  "settings.json": readJson("settings.json", {
    offline_minutes: 5, hdd_warn_pct: 80, hdd_crit_pct: 90,
    av_defs_max_days: 7, temp_files_warn_mb: 2048, pending_updates_warn: 10,
    ping_dvrs: true, base_url: "", retention_days: 30,
  }),
};
let usersStore, companies, devicesStore, events, history, activityLog, settingsStore;
function loadAll() {
  usersStore = readJson("users.json", null);
  companies = (readJson("companies.json", null) || STORES["companies.json"]).companies;
  devicesStore = (readJson("devices.json", null) || STORES["devices.json"]).devices;
  events = readJson("events.json", []);
  history = readJson("history.json", {});
  activityLog = readJson("activity.json", []);
  settingsStore = { ...STORES["settings.json"], ...readJson("settings.json", {}) };
  STORES["companies.json"].companies = companies;
  STORES["devices.json"].devices = devicesStore;
  STORES["events.json"] = events;
  STORES["history.json"] = history;
  STORES["activity.json"] = activityLog;
  STORES["settings.json"] = settingsStore;
}
loadAll();
const saveSettings = () => writeJsonAtomic("settings.json", settingsStore);
const saveUsers = () => writeJsonAtomic("users.json", usersStore);

// first-run admin seeding
if (!usersStore || !Array.isArray(usersStore.users) || usersStore.users.length === 0) {
  if (!ADMIN_PASSWORD) {
    console.error("FATAL: no users found and ADMIN_PASSWORD is not set.");
    console.error("Start with:  ADMIN_PASSWORD='StrongPass123' node server.mjs");
    process.exit(1);
  }
  const { salt, hash } = hashPassword(ADMIN_PASSWORD);
  usersStore = { users: [{ id: randomId(), username: ADMIN_USERNAME, salt, hash, role: "admin", display_name: "Administrator", created: now() }] };
  saveUsers();
  console.log(`Seeded admin user "${ADMIN_USERNAME}".`);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString("hex") };
}
function verifyPassword(password, salt, expectedHash) {
  try { return crypto.timingSafeEqual(crypto.scryptSync(password, salt, 64), Buffer.from(expectedHash, "hex")); }
  catch { return false; }
}
const findUser = (name) => usersStore.users.find((u) => u.username === name);
const findUserById = (id) => usersStore.users.find((u) => u.id === id);
const findCompany = (id) => companies.find((c) => c.id === id);
const findDevice = (id) => devicesStore.find((d) => d.id === id);

// ---------------------------------------------------------------- sessions
function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return body + "." + sig;
}
function verifySession(token) {
  if (!token || typeof token !== "string") return null;
  const i = token.lastIndexOf(".");
  if (i < 0) return null;
  const body = token.slice(0, i), sig = token.slice(i + 1);
  const expect = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null; } catch { return null; }
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    if (p.exp < now()) return null;
    return p;
  } catch { return null; }
}
function createSessionCookie(user) {
  const payload = { uid: user.id, exp: now() + SESSION_TTL_H * 3600 * 1000 };
  return "session=" + signSession(payload) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + SESSION_TTL_H * 3600;
}
const parseCookies = (req) => Object.fromEntries((req.headers.cookie || "").split(";")
  .map((p) => { const i = p.indexOf("="); return i > 0 ? [p.slice(0, i).trim(), p.slice(i + 1).trim()] : null; }).filter(Boolean));
function authUser(req) {
  const payload = verifySession(parseCookies(req).session);
  return payload ? findUserById(payload.uid) || null : null;
}
function logActivity(user, action, detail = "") {
  activityLog.push({ id: randomId(), ts: now(), username: user?.username || "system", role: user?.role || "system", action, detail: String(detail).slice(0, 500) });
  if (activityLog.length > 5000) activityLog.splice(0, activityLog.length - 5000);
  persistSoon("activity.json");
}
// login rate limiting
const loginAttempts = new Map();
function loginBlocked(key) { const a = loginAttempts.get(key); return a && a.lockUntil > now(); }
function loginFail(key) {
  const a = loginAttempts.get(key) || { count: 0, lockUntil: 0 };
  if (++a.count >= 5) { a.lockUntil = now() + 60000; a.count = 0; }
  loginAttempts.set(key, a);
}
const loginOk = (key) => loginAttempts.delete(key);

// ================================================================ QR ENCODER
// Vendored, well-tested implementation: qrcode-generator 1.4.4 (MIT, (c) Kazuhiko Arase)
// https://github.com/kazuhikoarase/qrcode-generator — loaded from ./qrlib.cjs
import { createRequire } from "node:module";
const _require = createRequire(import.meta.url);
const qrcodegen = _require("./qrlib.cjs");
function qrSvg(text, px = 220) {
  const qr = qrcodegen(0, "M");
  qr.addData(text, "Byte");
  qr.make();
  const n = qr.getModuleCount(), quiet = 4, size = n + quiet * 2;
  let rects = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++)
    if (qr.isDark(r, c)) rects += `<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">` +
    `<rect width="${size}" height="${size}" fill="#ffffff"/><g fill="#0d1424">${rects}</g></svg>`;
}

// ------------------------------------------------------------ P2P payload parsing
// Parses QR contents found on DVR/NVR labels (Hikvision / Dahua / generic).
// NEVER connects anywhere — it only extracts identification data.
function parseP2PPayload(text) {
  const t = String(text || "").trim();
  const out = { raw: t.slice(0, 300), brand: null, serial: null, verify_code: null, ip: null, extra: {} };
  // Hikvision format e.g. {"sn":"DS-...", "c":"ABCDEF"} or "DS-XXXXXX-YYYYYYYY#ABCDEF" / 4A414348...
  try {
    const j = JSON.parse(t);
    const sn = j.sn || j.SN || j.serial || j.serialNumber || j.uuid || j.UUID || j.p2p_id;
    const code = j.c || j.code || j.verify || j.verification || j.check;
    if (sn) { out.serial = String(sn); out.brand = j.brand || (String(sn).startsWith("DS-") ? "hikvision" : null); }
    if (code) out.verify_code = String(code);
    for (const [k, v] of Object.entries(j)) if (typeof v === "string" && v.length < 80) out.extra[k] = v;
    if (out.serial) return out;
  } catch {}
  // "serial#code" pattern (Hikvision SADP / iVMS label)
  let m = t.match(/^([A-Z0-9\-/._]{8,}?)\s*[#|,;|]\s*([A-Z0-9]{4,10})$/i);
  if (m) { out.serial = m[1].toUpperCase(); out.verify_code = m[2].toUpperCase(); if (out.serial.startsWith("DS-")) out.brand = "hikvision"; return out; }
  // labeled fields
  const snM = t.match(/(?:sn|serial(?:\s*(?:number|no|#|\.:)?)?)\s*[:=]\s*([A-Za-z0-9\-_.]{6,})/i);
  const codeM = t.match(/(?:verify(?:\s*code)?|code|c|check)\s*[:=]\s*([A-Za-z0-9]{4,10})\b/i);
  if (snM) { out.serial = snM[1]; if (/DS-/i.test(snM[1])) out.brand = "hikvision"; }
  if (codeM) out.verify_code = codeM[1].toUpperCase();
  const ipM = t.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  if (ipM) out.ip = ipM[1];
  if (out.serial) return out;
  // generic: long alphanumeric token = serial
  const g = t.match(/\b[A-Z0-9]{10,20}\b/);
  if (g) { out.serial = g[0]; return out; }
  return null;
}

// ================================================================ HTTP CORE
function sendJson(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}
function readBody(req, limit = 25e6) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > limit) req.destroy(); });
    req.on("end", () => { try { resolve(data ? JSON.parse(data) : {}); } catch { resolve(null); } });
    req.on("error", () => resolve(null));
  });
}
function requireAuth(req, res) {
  const user = authUser(req);
  if (!user) { sendJson(res, 401, { error: "authentication required" }); return null; }
  return user;
}
function requireAdmin(req, res) {
  const user = requireAuth(req, res);
  if (user && user.role !== "admin") { sendJson(res, 403, { error: "admin role required" }); return null; }
  return user;
}
function requireCompanyAccess(user, companyId) {
  // admin sees everything; viewer also read-only everywhere (single-tenant operators)
  return true;
}
const routes = [];
function route(method, pattern, handler) {
  const names = [];
  const rx = new RegExp("^" + pattern.replace(/:[^/]+/g, (mm) => { names.push(mm.slice(1)); return "([^/]+)"; }) + "$");
  routes.push({ method, rx, names, handler });
}
// ================================================================ NETWORK PROBES
function ping(host, count = 1, timeoutMs = 1500) {
  return new Promise((resolve) => {
    execFile("ping", ["-c", String(count), "-W", String(Math.max(1, Math.round(timeoutMs / 1000))), host],
      { timeout: timeoutMs + 2000 }, (err, stdout) => {
        if (err && !stdout) return resolve({ online: false, latency_ms: null });
        const ok = /1 received|time[=<]/.test(stdout || "");
        const t = /time[=<]([\d.]+)\s*ms/.exec(stdout || "");
        resolve({ online: ok, latency_ms: ok && t ? Math.round(parseFloat(t[1])) : null });
      });
  });
}
function tcpOpen(host, port, timeout = 2500) {
  return new Promise((resolve) => {
    const net = setTimeout(() => { sock.destroy(); resolve(false); }, timeout);
    const sock = net.connect({ host, port }, () => { sock.destroy(); clearTimeout(net); resolve(true); });
    sock.on("error", () => { clearTimeout(net); resolve(false); });
  });
}
function parseAuthHeader(h) {
  const out = {};
  for (const part of h.split(/,\s*/)) {
    const m = /(\w+)=(?:"([^"]*)"|([^,]*))/.exec(part);
    if (m) out[m[1]] = m[2] ?? m[3] ?? "";
  }
  return out;
}
const md5hex = (s) => crypto.createHash("md5").update(s).digest("hex");
async function fetchWithDigest(url, { username = "", password = "", timeoutS = 8, headers = {} } = {}) {
  const first = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutS * 1000) });
  if (first.status !== 401 || !username) return first;
  const www = first.headers.get("www-authenticate") || "";
  const params = www.toLowerCase().includes("digest") ? parseAuthHeader(www) : null;
  first.body?.cancel();
  if (!params) { // basic fallback
    const b64 = Buffer.from(username + ":" + password).toString("base64");
    return fetch(url, { headers: { ...headers, Authorization: "Basic " + b64 }, signal: AbortSignal.timeout(timeoutS * 1000) });
  }
  const uri = new URL(url).pathname + new URL(url).search;
  const nc = "00000001", cnonce = crypto.randomBytes(8).toString("hex");
  const qop = params.qop || "auth";
  const ha1 = md5hex(`${username}:${params.realm}:${password}`);
  const ha2 = md5hex(`GET:${uri}`);
  const response = md5hex(`${ha1}:${params.nonce}:${nc}:${cnonce}:${qop}:${ha2}`);
  const auth = `Digest username="${username}", realm="${params.realm}", nonce="${params.nonce}", uri="${uri}", ` +
    `qop=${qop}, nc=${nc}, cnonce="${cnonce}", response="${response}", opaque="${params.opaque || ""}"`;
  return fetch(url, { headers: { ...headers, Authorization: auth }, signal: AbortSignal.timeout(timeoutS * 1000) });
}
function xmlTagText(xml, tag) {
  const m = new RegExp("<" + tag + "(?:\\s[^>]*)?>(<![CDATA[\\s\\S]*?]]>|[\\s\\S]*?)</" + tag + ">", "i").exec(xml);
  if (!m) return null;
  const v = m[1].replace(/^<!\[CDATA\[/, "").replace(/\]\]>$/, "").trim();
  return v || null;
}
function xmlBlocks(xml, tag) {
  const out = [];
  const rx = new RegExp("<" + tag + "(?:\\s[^>]*)?>[\\s\\S]*?</" + tag + ">", "gi");
  let m; while ((m = rx.exec(xml))) out.push(m[0]);
  return out;
}
function makeDisk(id, name, statusRaw, capacityMb, freeMb, prop) {
  const capGb = capacityMb ? Math.round((capacityMb / 1024) * 10) / 10 : null;
  const freeGb = freeMb != null ? Math.round((freeMb / 1024) * 10) / 10 : null;
  const usedPct = capacityMb && freeMb != null && capacityMb > 0 ? Math.round(((capacityMb - freeMb) / capacityMb) * 1000) / 10 : null;
  const s = (statusRaw || "").toLowerCase();
  let level = "unknown";
  if (/(error|fail|critical|abnormal|damaged)/.test(s) || /(no disk|absent|missing|notexist|not exist)/.test(s)) level = "critical";
  else if (/(unformat|readonly|read-only|sleep)/.test(s)) level = "warning";
  else if (usedPct != null || /^(ok|normal|working|ready|exist)$/.test(s)) level = "ok";
  return { id, name: name || (id ? "HDD " + id : "HDD"), status: statusRaw || "unknown", level, capacity_gb: capGb, free_gb: freeGb, used_pct: usedPct, property: prop };
}
const numOrNull = (v) => { const n = parseFloat(v); return isNaN(n) ? null : n; };
function blankDvrResult() {
  return {
    reachable_http: false, ping_ms: null, tcp_ok: null, error: null, detected_brand: null,
    info: {}, hdd: { supported: false, reason: "not retrieved", disks: [] },
    cameras: { supported: false, reason: "not retrieved", channels: [] },
    alarms: { supported: false, reason: "not retrieved", items: [] },
  };
}
// NOTE: read-only metadata probing only. No video streams, no playback, no PTZ.
async function hikvisionProbe(dev, password) {
  const base = `http://${dev.ip}:${dev.http_port || 80}`;
  const user = dev.username || "";
  const out = blankDvrResult();
  out.detected_brand = "hikvision";
  try {
    const res = await fetchWithDigest(`${base}/ISAPI/System/deviceInfo`, { username: user, password });
    if (res.status === 200) {
      out.reachable_http = true;
      const xml = await res.text();
      for (const [k, tags] of Object.entries({
        device_name: ["deviceName"], model: ["deviceModel", "model"], serial: ["deviceSerialNumber", "serialNumber"],
        firmware: ["firmwareVersion"], hardware: ["hardwareVersion", "hardware"], type: ["deviceType"],
        machine_name: ["machineName"], oem: ["manufacturer"],
      })) for (const tg of tags) { const v = xmlTagText(xml, tg); if (v) { out.info[k] = v; break; } }
    } else if (res.status === 401 || res.status === 403) { out.error = `authentication failed (HTTP ${res.status})`; return out; }
    else { out.error = `ISAPI deviceInfo HTTP ${res.status}`; return out; }
  } catch (e) { out.error = "connection error: " + e.message; return out; }

  try { // HDD
    const res = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/Storage/hdd`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const disks = xmlBlocks(xml, "HDD").map((b) => {
        let status = xmlTagText(b, "hddStatus") || xmlTagText(b, "status");
        const err = xmlTagText(b, "errorStatus");
        if (err && err.toUpperCase() !== "NOERROR") status = err;
        return makeDisk(xmlTagText(b, "id"), null, status, numOrNull(xmlTagText(b, "capacity")), numOrNull(xmlTagText(b, "freeSpace")), xmlTagText(b, "property"));
      }).filter((d) => d.id != null || d.status !== "unknown");
      out.hdd = disks.length ? { supported: true, reason: null, disks } : { supported: false, reason: "device answered but reported no HDD entries", disks: [] };
    } else out.hdd = { supported: false, reason: `ISAPI Storage/hdd HTTP ${res.status}`, disks: [] };
  } catch (e) { out.hdd = { supported: false, reason: "query failed: " + e.message, disks: [] }; }

  try { // camera channels (status + config names). NO video URLs are stored or used.
    const res = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/InputProxy/channels/status`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const cfg = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/InputProxy/channels`, { username: user, password }).catch(() => null);
      const cfgXml = cfg && cfg.status === 200 ? await cfg.text() : "";
      const chans = xmlBlocks(xml, "InputProxyChannelStatus").map((b) => {
        const id = xmlTagText(b, "id");
        const status = xmlTagText(b, "proxyChannelStatus") || xmlTagText(b, "status") || "unknown";
        const sl = status.toLowerCase();
        let name = xmlTagText(b, "name");
        if (!name && cfgXml) {
          const cfgBlock = xmlBlocks(cfgXml, "InputProxyChannel").find((cb) => xmlTagText(cb, "id") === id);
          if (cfgBlock) name = xmlTagText(cfgBlock, "name");
        }
        return { id, name, status, level: sl.includes("online") ? "ok" : sl.includes("offline") ? "critical" : "unknown" };
      });
      out.cameras = chans.length
        ? { supported: true, reason: null, channels: chans, note: "Camera model / serial / firmware are not exposed by the recorder HTTP API — channel name and connection status only." }
        : { supported: false, reason: "device answered but reported no channel status", channels: [] };
    } else out.cameras = { supported: false, reason: `channel status endpoint HTTP ${res.status} — firmware may not support it`, channels: [] };
  } catch (e) { out.cameras = { supported: false, reason: "query failed: " + e.message, channels: [] }; }

  try { // one-shot event/alert attempt (alertStream is not usable for one-shot)
    const res = await fetchWithDigest(`${base}/ISAPI/Event/notification/httpHosts`, { username: user, password }).catch(() => null);
    out.alarms = { supported: false, reason: "Device-side alarm log requires the ISAPI alertStream (long-lived connection) — not queried in read-only one-shot mode. Use this platform's alert engine instead.", items: [] };
  } catch { out.alarms = { supported: false, reason: "alarm log not retrievable", items: [] }; }
  return out;
}
async function dahuaProbe(dev, password) {
  const base = `http://${dev.ip}:${dev.http_port || 80}`;
  const user = dev.username || "";
  const out = blankDvrResult();
  out.detected_brand = "dahua";
  try {
    const res = await fetchWithDigest(`${base}/cgi-bin/magicBox.cgi?action=getSystemInfo&retrieveInfo=true`, { username: user, password });
    if (res.status === 200) {
      out.reachable_http = true;
      const xml = await res.text();
      for (const [k, tags] of Object.entries({
        device_name: ["deviceName"], model: ["deviceType", "model"], serial: ["serialNumber"],
        firmware: ["softwareVersion", "firmwareVersion"], hardware: ["hardwareVersion"], type: ["deviceType"],
      })) for (const tg of tags) { const v = xmlTagText(xml, tg); if (v) { out.info[k] = v; break; } }
    } else if (res.status === 401 || res.status === 403) { out.error = `authentication failed (HTTP ${res.status})`; return out; }
    else { out.error = `magicBox.cgi HTTP ${res.status}`; return out; }
  } catch (e) { out.error = "connection error: " + e.message; return out; }

  try {
    const res = await fetchWithDigest(`${base}/cgi-bin/storage.cgi?action=listHDDInfo`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const disks = xmlBlocks(xml, "Item").map((b) =>
        makeDisk(xmlTagText(b, "ID") ?? xmlTagText(b, "id"), xmlTagText(b, "Name") || xmlTagText(b, "name"),
          xmlTagText(b, "Status") || xmlTagText(b, "status"),
          numOrNull(xmlTagText(b, "Size") || xmlTagText(b, "size")),
          numOrNull(xmlTagText(b, "FreeSize") || xmlTagText(b, "freesize")),
          xmlTagText(b, "Property") || xmlTagText(b, "property")));
      out.hdd = disks.length ? { supported: true, reason: null, disks } : { supported: false, reason: "device answered but reported no HDD entries", disks: [] };
    } else out.hdd = { supported: false, reason: `storage.cgi HTTP ${res.status}`, disks: [] };
  } catch (e) { out.hdd = { supported: false, reason: "query failed: " + e.message, disks: [] }; }

  try {
    const res = await fetchWithDigest(`${base}/cgi-bin/devStat.cgi?action=getVideoLossStat`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const chans = xmlBlocks(xml, "Item").concat(xmlBlocks(xml, "VideoLossStat")).map((b) => {
        const ch = xmlTagText(b, "channel") ?? xmlTagText(b, "id");
        const stat = (xmlTagText(b, "status") || xmlTagText(b, "stat") || "").toLowerCase();
        const loss = ["1", "true", "loss", "yes"].includes(stat);
        return { id: ch, name: null, status: loss ? "video loss" : "normal", level: loss ? "critical" : "ok" };
      }).filter((c) => c.id != null);
      out.cameras = chans.length
        ? { supported: true, reason: null, channels: chans, note: "Dahua HTTP API exposes video-loss status; camera model / serial / firmware are not exposed by the recorder HTTP API." }
        : { supported: false, reason: "device answered but reported no channel status", channels: [] };
    } else out.cameras = { supported: false, reason: `video-loss endpoint HTTP ${res.status} — model may not support it`, channels: [] };
  } catch (e) { out.cameras = { supported: false, reason: "query failed: " + e.message, channels: [] }; }

  out.alarms = { supported: false, reason: "Alarm history requires eventManager streaming — not queried in read-only one-shot mode. Use this platform's alert engine instead.", items: [] };
  return out;
}
async function probeDvr(dev, password) {
  const started = now();
  const pg = await ping(dev.ip, 1, 1500).catch(() => ({ online: false }));
  const out = blankDvrResult();
  out.ping_ms = pg.online ? pg.latency_ms : null;
  if (dev.brand === "hikvision") return { ...out, ...(await hikvisionProbe(dev, password)), ping_ms: out.ping_ms };
  if (dev.brand === "dahua") return { ...out, ...(await dahuaProbe(dev, password)), ping_ms: out.ping_ms };
  // auto-detect: try Hikvision then Dahua
  const h = await hikvisionProbe(dev, password).catch(() => blankDvrResult());
  if (h.reachable_http) return { ...out, ...h, ping_ms: out.ping_ms };
  const d = await dahuaProbe(dev, password).catch(() => blankDvrResult());
  if (d.reachable_http) return { ...out, ...d, ping_ms: out.ping_ms };
  return { ...out, ...(d.error ? d : h), ping_ms: out.ping_ms };
}
//<!--__PROBES__-->
// ================================================================ EVENTS / ALERTS
function addEvent(severity, category, message, dev = null, companyId = null) {
  const e = {
    id: randomId(), ts: now(), severity, category, message: String(message).slice(0, 400),
    device_id: dev?.id || null, device_name: dev?.name || null,
    company_id: companyId || dev?.company_id || null,
  };
  events.push(e);
  if (events.length > 10000) events.splice(0, events.length - 10000);
  persistSoon("events.json");
  return e;
}
function pushHistory(devId, entry) {
  if (!history[devId]) history[devId] = [];
  history[devId].push({ ts: now(), ...entry });
  if (history[devId].length > 400) history[devId].splice(0, history[devId].length - 400);
  persistSoon("history.json");
}
function raiseAlert(dev, key, severity, category, message, companyId = null) {
  if (!dev.alert_state) dev.alert_state = {};
  const prev = dev.alert_state[key];
  dev.alert_state[key] = severity;
  if (prev !== severity) {
    addEvent(severity, category, message, dev, companyId);
    persistSoon("devices.json");
  }
}
function clearAlert(dev, key, note) {
  if (!dev.alert_state || !dev.alert_state[key]) return;
  delete dev.alert_state[key];
  addEvent("info", "resolved", note || `cleared: ${key}`, dev);
  persistSoon("devices.json");
}
function publicDevice(dev, user) {
  const c = findCompany(dev.company_id);
  return {
    id: dev.id, type: dev.type, company_id: dev.company_id, company_name: c?.name || "—",
    company_status: c?.status || null, site: dev.site || "", department: dev.department || "",
    name: dev.name, hostname: dev.hostname || null, ip: dev.ip || null, mac: dev.mac || null,
    os: dev.os || null, vendor: dev.vendor || null, model: dev.model || null, serial: dev.serial || null,
    brand: dev.brand || null, p2p: dev.p2p || null, status: dev.status || "pending",
    has_agent: !!dev.agent, agent_version: dev.agent?.version || null,
    has_probe: !!dev.info, demo: !!dev.demo,
    last_sync: dev.last_sync || null, created: dev.created,
    alert_state: dev.alert_state || {},
    monitoring: user ? dev.monitoring || null : null,
    info: user ? dev.info || null : null,
  };
}
function setStatus(dev, status) {
  if (dev.status === status) return;
  const prev = dev.status;
  dev.status = status;
  if (status === "online" && prev !== "online") addEvent("info", "device_online", `${dev.name} is online (agent heartbeat restored)`, dev);
  if (status === "offline") addEvent("warning", "device_offline", `${dev.name} disconnected — no agent heartbeat for over ${settingsStore.offline_minutes} min`, dev);
  persistSoon("devices.json");
}

// threshold evaluation for agent monitoring payloads
function evaluateMonitoring(dev) {
  const mo = dev.monitoring || {};
  const S = settingsStore;
  const disks = mo.disks || [];
  for (const d of disks) {
    if (d.health && !/healthy|good|ok/i.test(d.health)) {
      raiseAlert(dev, "hdd_" + d.device, "critical", "hdd",
        `${dev.name}: disk ${d.device} health reported "${d.health}"`, dev.company_id);
    } else clearAlert(dev, "hdd_" + d.device, `${dev.name}: disk ${d.device} health back to normal`);
    if (d.used_pct != null) {
      if (d.used_pct >= S.hdd_crit_pct) raiseAlert(dev, "hddcap_" + d.device, "critical", "hdd",
        `${dev.name}: disk ${d.device} is ${d.used_pct}% full (critical threshold ${S.hdd_crit_pct}%)`, dev.company_id);
      else if (d.used_pct >= S.hdd_warn_pct) raiseAlert(dev, "hddcap_" + d.device, "warning", "hdd",
        `${dev.name}: disk ${d.device} is ${d.used_pct}% full (warning threshold ${S.hdd_warn_pct}%)`, dev.company_id);
      else clearAlert(dev, "hddcap_" + d.device, `${dev.name}: disk ${d.device} usage back under threshold`);
    }
  }
  const av = mo.antivirus;
  if (av) {
    if (av.status && !/active|enabled|ok/i.test(av.status)) raiseAlert(dev, "av_status", "critical", "antivirus",
      `${dev.name}: antivirus is ${av.status}${av.name ? " (" + av.name + ")" : ""}`, dev.company_id);
    else clearAlert(dev, "av_status", `${dev.name}: antivirus active`);
    if (av.definitions_days != null && av.definitions_days > S.av_defs_max_days) raiseAlert(dev, "av_defs", "warning", "antivirus",
      `${dev.name}: antivirus definitions are ${av.definitions_days} days old (max ${S.av_defs_max_days})`, dev.company_id);
    else clearAlert(dev, "av_defs", `${dev.name}: antivirus definitions up to date`);
  }
  if (mo.firewall_enabled === false) raiseAlert(dev, "firewall", "warning", "security",
    `${dev.name}: Windows Firewall is disabled`, dev.company_id);
  else if (mo.firewall_enabled === true) clearAlert(dev, "firewall", `${dev.name}: firewall enabled`);
  if (mo.temp_files_mb != null && mo.temp_files_mb >= S.temp_files_warn_mb) raiseAlert(dev, "tempfiles", "info", "maintenance",
    `${dev.name}: temporary files reached ${(mo.temp_files_mb / 1024).toFixed(1)} GB (threshold ${(S.temp_files_warn_mb / 1024).toFixed(1)} GB)`, dev.company_id);
  else if (mo.temp_files_mb != null) clearAlert(dev, "tempfiles", `${dev.name}: temp files under threshold`);
  if (mo.pending_updates != null && mo.pending_updates > S.pending_updates_warn) raiseAlert(dev, "updates", "warning", "windows_update",
    `${dev.name}: ${mo.pending_updates} Windows updates pending`, dev.company_id);
  else if (mo.pending_updates != null) clearAlert(dev, "updates", `${dev.name}: Windows updates up to date`);
}

// ------------------------------------------------------------------ auth API
route("POST", "/api/login", async (req, res) => {
  const body = await readBody(req);
  const username = (body?.username || "").trim();
  const key = username + "|" + (req.socket.remoteAddress || "");
  if (loginBlocked(key)) return sendJson(res, 429, { error: "too many failed attempts — try again in 1 minute" });
  const u = findUser(username);
  if (!u || !verifyPassword(body?.password || "", u.salt, u.hash)) { loginFail(key); return sendJson(res, 401, { error: "invalid username or password" }); }
  loginOk(key);
  res.setHeader("Set-Cookie", createSessionCookie(u));
  logActivity(u, "login", "signed in");
  sendJson(res, 200, { ok: true, username: u.username, role: u.role });
});
route("POST", "/api/logout", async (req, res) => {
  const u = authUser(req); if (u) logActivity(u, "logout", "signed out");
  res.setHeader("Set-Cookie", "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
  sendJson(res, 200, { ok: true });
});
route("GET", "/api/me", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  sendJson(res, 200, { username: user.username, role: user.role, display_name: user.display_name || user.username });
});
route("POST", "/api/me/password", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  const b = await readBody(req);
  if (!verifyPassword(b?.current || "", user.salt, user.hash)) return sendJson(res, 400, { error: "current password is wrong" });
  if (!b?.new_password || b.new_password.length < 6) return sendJson(res, 400, { error: "new password must be at least 6 characters" });
  const { salt, hash } = hashPassword(b.new_password);
  Object.assign(user, { salt, hash });
  saveUsers(); logActivity(user, "password", "changed own password");
  sendJson(res, 200, { ok: true });
});

// ------------------------------------------------------------------ companies
function publicCompany(c) {
  const devs = devicesStore.filter((d) => d.company_id === c.id);
  return { ...c, device_count: devs.length, pc_count: devs.filter((d) => d.type === "pc").length, dvr_count: devs.filter((d) => d.type !== "pc").length };
}
route("GET", "/api/companies", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  sendJson(res, 200, { companies: companies.map(publicCompany) });
});
route("POST", "/api/companies", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const b = await readBody(req);
  if (!b?.name?.trim()) return sendJson(res, 400, { error: "company name is required" });
  const c = {
    id: randomId(), name: String(b.name).trim().slice(0, 100),
    color: /^#[0-9a-fA-F]{6}$/.test(b.color || "") ? b.color : ["#6366f1", "#8b5cf6", "#0ea5e9", "#10b981", "#f59e0b", "#f43f5e", "#64748b"][companies.length % 7],
    status: "active", reg_number: b.reg_number || "", tax_id: b.tax_id || "",
    address: b.address || "", city: b.city || "", country: b.country || "",
    contact_person: b.contact_person || "", phone: b.phone || "", email: b.email || "",
    notes: b.notes || "", contract: b.contract || "", sites: Array.isArray(b.sites) ? b.sites.map(String).slice(0, 20) : [],
    sites_count: b.sites_count ?? (Array.isArray(b.sites) ? b.sites.length : 0),
    created: now(),
  };
  companies.push(c);
  writeJsonAtomic("companies.json", { companies });
  logActivity(admin, "company_create", `created company "${c.name}"`);
  addEvent("info", "company", `company "${c.name}" registered`, null, c.id);
  sendJson(res, 200, { company: publicCompany(c) });
});
route("PUT", "/api/companies/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const c = findCompany(params.id);
  if (!c) return sendJson(res, 404, { error: "company not found" });
  const b = await readBody(req);
  for (const k of ["name", "color", "reg_number", "tax_id", "address", "city", "country", "contact_person", "phone", "email", "notes", "contract"]) {
    if (b?.[k] !== undefined) c[k] = String(b[k]).slice(0, 300);
  }
  if (Array.isArray(b?.sites)) c.sites = b.sites.map(String).slice(0, 20);
  if (b?.sites_count !== undefined) c.sites_count = parseInt(b.sites_count, 10) || c.sites.length;
  writeJsonAtomic("companies.json", { companies });
  logActivity(admin, "company_update", `updated company "${c.name}"`);
  sendJson(res, 200, { company: publicCompany(c) });
});
route("POST", "/api/companies/:id/archive", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const c = findCompany(params.id);
  if (!c) return sendJson(res, 404, { error: "company not found" });
  const b = await readBody(req);
  c.status = b?.archive === false ? "active" : "archived";
  writeJsonAtomic("companies.json", { companies });
  logActivity(admin, c.status === "archived" ? "company_archive" : "company_restore", `${c.status === "archived" ? "archived" : "restored"} company "${c.name}"`);
  sendJson(res, 200, { company: publicCompany(c) });
});
route("DELETE", "/api/companies/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const i = companies.findIndex((c) => c.id === params.id);
  if (i < 0) return sendJson(res, 404, { error: "company not found" });
  const c = companies[i];
  const n = devicesStore.filter((d) => d.company_id === c.id).length;
  if (n > 0) return sendJson(res, 400, { error: `company still has ${n} device(s) — move or delete them first` });
  companies.splice(i, 1);
  writeJsonAtomic("companies.json", { companies });
  logActivity(admin, "company_delete", `deleted company "${c.name}"`);
  sendJson(res, 200, { ok: true });
});
route("GET", "/api/companies/:id/dashboard", async (req, res, params) => {
  const user = requireAuth(req, res); if (!user) return;
  const c = findCompany(params.id);
  if (!c) return sendJson(res, 404, { error: "company not found" });
  sendJson(res, 200, { company: publicCompany(c), stats: companyStats(c.id) });
});
function companyStats(companyId) {
  const devs = devicesStore.filter((d) => d.company_id === companyId);
  const st = { devices: devs.length, pcs: 0, dvrs: 0, online: 0, offline: 0, pending: 0, unreachable: 0,
    critical: 0, warnings: 0, hdd_alerts: 0, av_alerts: 0 };
  for (const d of devs) {
    if (d.type === "pc") st.pcs++; else st.dvrs++;
    st[d.status in st ? d.status : "pending"]++;
    const sev = Object.values(d.alert_state || {});
    st.critical += sev.filter((s) => s === "critical").length;
    st.warnings += sev.filter((s) => s === "warning").length;
    for (const [k] of Object.entries(d.alert_state || {})) {
      if (k.startsWith("hdd")) st.hdd_alerts++;
      if (k.startsWith("av") || k === "firewall") st.av_alerts++;
    }
  }
  return st;
}

// ------------------------------------------------------------------ devices
function deviceEnrollPayload(dev) {
  const base = (settingsStore.base_url || "").replace(/\/$/, "");
  const short = `ITIMS1|${dev.id}|${dev.agent.key}`;
  if (base && base.length <= 40) {
    const full = `ITIMS2|${base}|${dev.id}|${dev.agent.key}`;
    try { qrMatrix(full); return full; } catch {}
  }
  return short;
}
route("GET", "/api/devices", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  const q = new URL(req.url, "http://x").searchParams;
  let list = [...devicesStore].reverse();
  if (q.get("company_id")) list = list.filter((d) => d.company_id === q.get("company_id"));
  if (q.get("type")) list = list.filter((d) => d.type === q.get("type"));
  if (q.get("status")) list = list.filter((d) => d.status === q.get("status"));
  const search = (q.get("search") || "").toLowerCase();
  if (search) list = list.filter((d) => [d.name, d.hostname, d.ip, d.mac, d.serial, d.p2p?.serial, d.model, d.vendor, d.site, d.department]
    .some((v) => v && String(v).toLowerCase().includes(search)));
  sendJson(res, 200, { devices: list.map((d) => publicDevice(d, user)) });
});
route("GET", "/api/devices/:id", async (req, res, params) => {
  const user = requireAuth(req, res); if (!user) return;
  const dev = findDevice(params.id);
  if (!dev) return sendJson(res, 404, { error: "device not found" });
  const hist = (history[dev.id] || []).slice(-100);
  const evts = events.filter((e) => e.device_id === dev.id).reverse().slice(0, 50);
  sendJson(res, 200, { device: publicDevice(dev, user), history: hist, events: evts });
});
route("POST", "/api/devices", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const b = await readBody(req);
  if (!b?.name?.trim()) return sendJson(res, 400, { error: "device name is required" });
  if (!b?.company_id || !findCompany(b.company_id)) return sendJson(res, 400, { error: "valid company_id is required" });
  const type = b.type === "pc" ? "pc" : "dvr";
  const dev = {
    id: randomId(), type, company_id: b.company_id,
    site: String(b.site || "").slice(0, 80), department: String(b.department || "").slice(0, 80),
    name: String(b.name).trim().slice(0, 100), hostname: b.hostname || null, ip: b.ip || null,
    mac: b.mac || null, os: b.os || null, vendor: b.vendor || null, model: b.model || null,
    serial: b.serial || null, brand: type === "dvr" ? (b.brand || "auto") : null,
    username: b.username || null, http_port: b.http_port || null,
    p2p: (b.p2p_serial || b.verify_code) ? { serial: b.p2p_serial || null, verify_code: b.verify_code || null } : null,
    status: "pending", monitoring: null, info: null, alert_state: {},
    agent: type === "pc" ? { key: randomToken(), enrolled_at: null, version: null } : null,
    demo: !!b.demo, created: now(),
  };
  devicesStore.push(dev);
  if (dev.username && b.password) {
    devicePasswords.set(dev.id, String(b.password));
    writeJsonAtomic("device_passwords.json", Object.fromEntries(devicePasswords));
  }
  writeJsonAtomic("devices.json", { devices: devicesStore });
  logActivity(admin, "device_create", `registered ${type === "pc" ? "PC" : "DVR/NVR"} "${dev.name}"`);
  addEvent("info", "system", `${type === "pc" ? "PC" : "DVR/NVR"} "${dev.name}" registered (waiting for ${type === "pc" ? "agent" : "first probe"})`, dev);
  sendJson(res, 200, { device: publicDevice(dev, admin), enroll_payload: dev.agent ? deviceEnrollPayload(dev) : null });
});
route("PUT", "/api/devices/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const dev = findDevice(params.id);
  if (!dev) return sendJson(res, 404, { error: "device not found" });
  const b = await readBody(req);
  const movedTo = b?.company_id && b.company_id !== dev.company_id ? b.company_id : null;
  for (const k of ["name", "hostname", "ip", "mac", "os", "vendor", "model", "serial", "site", "department", "username", "http_port", "brand"]) {
    if (b?.[k] !== undefined) dev[k] = b[k] === "" ? null : String(b[k]).slice(0, 120);
  }
  if (b?.p2p_serial !== undefined || b?.verify_code !== undefined) {
    dev.p2p = { serial: b.p2p_serial ?? dev.p2p?.serial ?? null, verify_code: b.verify_code ?? dev.p2p?.verify_code ?? null };
  }
  if (b?.password) { devicePasswords.set(dev.id, String(b.password)); writeJsonAtomic("device_passwords.json", Object.fromEntries(devicePasswords)); }
  if (movedTo) {
    const c = findCompany(movedTo);
    if (!c) return sendJson(res, 400, { error: "target company not found" });
    const oldName = findCompany(dev.company_id)?.name || "?";
    dev.company_id = movedTo;
    logActivity(admin, "device_move", `moved device "${dev.name}" from "${oldName}" to "${c.name}"`);
    addEvent("info", "system", `device "${dev.name}" moved from company "${oldName}" to "${c.name}"`, dev);
  }
  writeJsonAtomic("devices.json", { devices: devicesStore });
  if (!movedTo) logActivity(admin, "device_update", `updated device "${dev.name}"`);
  sendJson(res, 200, { device: publicDevice(dev, admin) });
});
route("DELETE", "/api/devices/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const i = devicesStore.findIndex((d) => d.id === params.id);
  if (i < 0) return sendJson(res, 404, { error: "device not found" });
  const dev = devicesStore[i];
  devicesStore.splice(i, 1);
  delete history[dev.id];
  writeJsonAtomic("devices.json", { devices: devicesStore });
  writeJsonAtomic("history.json", history);
  logActivity(admin, "device_delete", `removed device "${dev.name}"`);
  sendJson(res, 200, { ok: true });
});
route("POST", "/api/devices/:id/revoke-agent", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const dev = findDevice(params.id);
  if (!dev || dev.type !== "pc") return sendJson(res, 404, { error: "PC device not found" });
  dev.agent = { key: randomToken(), enrolled_at: null, version: null };
  dev.last_sync = null;
  setStatus(dev, "pending");
  writeJsonAtomic("devices.json", { devices: devicesStore });
  logActivity(admin, "agent_revoke", `regenerated agent key for "${dev.name}"`);
  sendJson(res, 200, { device: publicDevice(dev, admin), enroll_payload: deviceEnrollPayload(dev) });
});
route("GET", "/api/devices/:id/enroll-token.json", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const dev = findDevice(params.id);
  if (!dev || dev.type !== "pc" || !dev.agent) return sendJson(res, 404, { error: "PC device not found" });
  sendJson(res, 200, { token: deviceEnrollPayload(dev), device_id: dev.id });
});
route("GET", "/api/devices/:id/qr.svg", async (req, res, params) => {
  const user = requireAuth(req, res); if (!user) return;
  const dev = findDevice(params.id);
  if (!dev) return sendJson(res, 404, { error: "device not found" });
  const payload = dev.agent ? deviceEnrollPayload(dev) : `ITIMSD|${dev.id}`;
  res.writeHead(200, { "Content-Type": "image/svg+xml", "Cache-Control": "no-store" });
  res.end(qrSvg(payload, 260));
});

// scan a P2P QR (DVR/NVR label) — parses only, never connects
route("POST", "/api/devices/from-qr", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const b = await readBody(req);
  const parsed = parseP2PPayload(b?.payload);
  if (!parsed || !parsed.serial) return sendJson(res, 400, { error: "could not find a device serial in this QR content", parsed });
  if (!b?.company_id || !findCompany(b.company_id)) return sendJson(res, 400, { error: "valid company_id is required" });
  const dev = {
    id: randomId(), type: "dvr", company_id: b.company_id,
    site: String(b.site || "").slice(0, 80), department: String(b.department || "").slice(0, 80),
    name: String(b.name || parsed.serial).trim().slice(0, 100),
    ip: parsed.ip || b.ip || null, brand: parsed.brand || b.brand || "auto",
    serial: parsed.serial, p2p: { serial: parsed.serial, verify_code: parsed.verify_code || null },
    status: "pending", monitoring: null, info: null, alert_state: {}, agent: null,
    demo: false, created: now(),
  };
  devicesStore.push(dev);
  writeJsonAtomic("devices.json", { devices: devicesStore });
  logActivity(admin, "qr_register", `registered DVR/NVR "${dev.name}" from P2P QR (serial ${parsed.serial})`);
  addEvent("info", "system", `DVR/NVR "${dev.name}" registered from P2P QR code (serial ${parsed.serial}) — no connection was made yet`, dev);
  sendJson(res, 200, { device: publicDevice(dev, admin), parsed });
});

// real probe (read-only metadata only)
route("POST", "/api/devices/:id/probe", async (req, res, params) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const dev = findDevice(params.id);
  if (!dev || dev.type !== "dvr") return sendJson(res, 404, { error: "DVR/NVR device not found" });
  if (!dev.ip) return sendJson(res, 400, { error: "this device has no IP address — P2P registration alone cannot retrieve data without a network path or the future agent" });
  const pw = devicePasswords.get(dev.id) || "";
  const result = await probeDvr(dev, pw);
  dev.info = result;
  dev.last_probe = now();
  if (result.reachable_http) {
    setStatus(dev, "online");
    dev.last_sync = now();
  } else {
    dev.status = result.ping_ms != null ? "unreachable" : "offline";
    addEvent("warning", "probe_failed", `probe of "${dev.name}" failed: ${result.error || "no answer"}`, dev);
  }
  if (result.hdd?.supported) {
    for (const dsk of result.hdd.disks) {
      if (dsk.level === "critical") raiseAlert(dev, "hdd_" + dsk.id, "critical", "hdd", `${dev.name}: HDD ${dsk.name} status "${dsk.status}"`, dev.company_id);
      else if (dsk.level === "warning") raiseAlert(dev, "hdd_" + dsk.id, "warning", "hdd", `${dev.name}: HDD ${dsk.name} status "${dsk.status}"`, dev.company_id);
      else clearAlert(dev, "hdd_" + dsk.id, `${dev.name}: HDD ${dsk.name} back to normal`);
    }
  }
  pushHistory(dev.id, { kind: "probe", reachable: result.reachable_http, ping_ms: result.ping_ms });
  writeJsonAtomic("devices.json", { devices: devicesStore });
  logActivity(admin, "device_probe", `probed DVR/NVR "${dev.name}" (${result.reachable_http ? "reachable" : "unreachable"})`);
  sendJson(res, 200, { device: publicDevice(dev, admin), probe: result });
});
const devicePasswords = new Map(Object.entries(readJson("device_passwords.json", {})));

// ------------------------------------------------------------------ agent API (Step 2 ready)
function agentConfig() {
  return { heartbeat_interval_s: Math.max(30, Math.min(3600, Math.round(settingsStore.offline_minutes * 30) || 60)), settings: {
    hdd_warn_pct: settingsStore.hdd_warn_pct, hdd_crit_pct: settingsStore.hdd_crit_pct,
    av_defs_max_days: settingsStore.av_defs_max_days, temp_files_warn_mb: settingsStore.temp_files_warn_mb } };
}
function agentAuth(req) {
  const h = req.headers.authorization || "";
  const key = h.replace(/^Bearer\s+/i, "").trim() || req.headers["x-agent-key"] || "";
  if (!key) return null;
  return devicesStore.find((d) => d.agent && d.agent.key === key) || null;
}
route("POST", "/api/agent/enroll", async (req, res) => {
  const b = await readBody(req);
  const token = String(b?.enroll_token || "");
  let dev = null;
  if (token.includes("|")) {
    const parts = token.split("|");
    const id = parts[parts.length - 2], key = parts[parts.length - 1];
    dev = devicesStore.find((d) => d.id === id && d.agent && d.agent.key === key) || null;
  }
  if (!dev) {
    dev = devicesStore.find((d) => d.id === (b?.device_id || "") && d.agent?.key === (b?.enroll_key || "")) || null;
  }
  if (!dev || dev.type !== "pc") return sendJson(res, 401, { error: "invalid enrollment token" });
  dev.hostname = String(b?.hostname || dev.hostname || os.hostname()).slice(0, 100);
  dev.os = String(b?.os || dev.os || "Windows").slice(0, 100);
  dev.mac = dev.mac || b?.mac || null;
  if (b?.ip) dev.ip = String(b.ip).slice(0, 45);
  dev.agent.enrolled_at = now();
  dev.agent.version = String(b?.agent_version || "unknown").slice(0, 30);
  if (!dev.name || dev.name === "New PC") dev.name = dev.hostname;
  writeJsonAtomic("devices.json", { devices: devicesStore });
  addEvent("info", "system", `agent enrolled on "${dev.hostname || dev.name}" (v${dev.agent.version})`, dev);
  sendJson(res, 200, { ok: true, agent_key: dev.agent.key, device_id: dev.id, config: agentConfig() });
});
route("GET", "/api/agent/config", async (req, res) => {
  const dev = agentAuth(req);
  if (!dev) return sendJson(res, 401, { error: "invalid agent key" });
  sendJson(res, 200, { ok: true, config: agentConfig(), device_id: dev.id });
});
route("POST", "/api/agent/heartbeat", async (req, res) => {
  const dev = agentAuth(req);
  if (!dev) return sendJson(res, 401, { error: "invalid agent key" });
  const b = await readBody(req, 5e6);
  if (!b) return sendJson(res, 400, { error: "invalid JSON" });
  const nOr = (v) => (typeof v === "number" && isFinite(v) ? v : null);
  const mo = {};
  mo.cpu_pct = nOr(b.cpu_pct); mo.ram_pct = nOr(b.ram_pct);
  mo.cpu_temp_c = nOr(b.cpu_temp_c); mo.gpu_temp_c = nOr(b.gpu_temp_c);
  mo.temp_files_mb = nOr(b.temp_files_mb); mo.pending_updates = nOr(b.pending_updates);
  mo.uptime_s = nOr(b.uptime_s);
  mo.firewall_enabled = typeof b.firewall_enabled === "boolean" ? b.firewall_enabled : null;
  if (b.antivirus && typeof b.antivirus === "object") {
    mo.antivirus = { name: String(b.antivirus.name || "").slice(0, 60), status: String(b.antivirus.status || "").slice(0, 30),
      definitions_days: nOr(b.antivirus.definitions_days) };
  }
  if (Array.isArray(b.disks)) mo.disks = b.disks.slice(0, 24).map((d) => ({
    device: String(d.device || "").slice(0, 10), health: String(d.health || "unknown").slice(0, 30),
    total_gb: nOr(d.total_gb), used_gb: nOr(d.used_gb), free_gb: nOr(d.free_gb),
    used_pct: nOr(d.used_pct), smart_status: String(d.smart_status || "").slice(0, 40),
  }));
  if (Array.isArray(b.services)) mo.services = b.services.slice(0, 100).map((s) => ({
    name: String(s.name || "").slice(0, 80), status: String(s.status || "").slice(0, 20), running: !!s.running }));
  mo.agent_version = String(b.agent_version || dev.agent.version || "").slice(0, 30);
  dev.monitoring = mo;
  dev.last_sync = now();
  if (dev.agent) dev.agent.version = mo.agent_version || dev.agent.version;
  setStatus(dev, "online");
  evaluateMonitoring(dev);
  pushHistory(dev.id, { kind: "agent", cpu_pct: mo.cpu_pct, ram_pct: mo.ram_pct,
    disks: (mo.disks || []).map((d) => ({ device: d.device, used_pct: d.used_pct })),
    temp_files_mb: mo.temp_files_mb, cpu_temp_c: mo.cpu_temp_c });
  writeJsonAtomic("devices.json", { devices: devicesStore });
  sendJson(res, 200, { ok: true, config: agentConfig() });
});

// ------------------------------------------------------------------ dashboards
route("GET", "/api/dashboard", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  const totals = { companies: companies.length, companies_active: companies.filter((c) => c.status === "active").length,
    pcs: 0, dvrs: 0, online: 0, offline: 0, pending: 0, unreachable: 0,
    critical_devices: 0, warning_devices: 0, hdd_alerts: 0, av_alerts: 0, demo_devices: 0 };
  for (const d of devicesStore) {
    if (d.type === "pc") totals.pcs++; else totals.dvrs++;
    if (d.demo) totals.demo_devices++;
    totals[d.status] = (totals[d.status] || 0) + 1;
    const sev = Object.values(d.alert_state || {});
    if (sev.includes("critical")) totals.critical_devices++;
    if (sev.includes("warning")) totals.warning_devices++;
    for (const k of Object.keys(d.alert_state || {})) {
      if (k.startsWith("hdd")) totals.hdd_alerts++;
      if (k.startsWith("av") || k === "firewall") totals.av_alerts++;
    }
  }
  const per_company = companies.map((c) => ({ id: c.id, name: c.name, color: c.color, status: c.status, ...companyStats(c.id) }));
  sendJson(res, 200, { totals, per_company, recent_events: [...events].reverse().slice(0, 15) });
});

// ------------------------------------------------------------------ events / notifications
route("GET", "/api/events", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  const q = new URL(req.url, "http://x").searchParams;
  const limit = Math.min(500, parseInt(q.get("limit") || "150", 10));
  let list = [...events].reverse();
  if (q.get("severity")) list = list.filter((e) => e.severity === q.get("severity"));
  if (q.get("category")) list = list.filter((e) => e.category === q.get("category"));
  if (q.get("company_id")) list = list.filter((e) => e.company_id === q.get("company_id"));
  const search = (q.get("search") || "").toLowerCase();
  if (search) list = list.filter((e) => (e.message + " " + (e.device_name || "")).toLowerCase().includes(search));
  const me = findUserById(authUser(req).id);
  const seen = me.notif_seen_ts || 0;
  const unread = events.filter((e) => e.ts > seen && e.severity !== "info").length;
  sendJson(res, 200, { events: list.slice(0, limit), unread, seen_ts: seen });
});
route("POST", "/api/notifications/seen", async (req, res) => {
  const user = requireAuth(req, res); if (!user) return;
  user.notif_seen_ts = now(); saveUsers();
  sendJson(res, 200, { ok: true });
});
route("POST", "/api/events/clear", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  events = []; writeJsonAtomic("events.json", events);
  logActivity(admin, "events_clear", "cleared notification history");
  sendJson(res, 200, { ok: true });
});

// ------------------------------------------------------------------ activity (admin)
route("GET", "/api/activity", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const q = new URL(req.url, "http://x").searchParams;
  const limit = Math.min(500, parseInt(q.get("limit") || "150", 10));
  const search = (q.get("search") || "").toLowerCase();
  let list = [...activityLog].reverse();
  if (search) list = list.filter((a) => (a.username + " " + a.action + " " + a.detail).toLowerCase().includes(search));
  sendJson(res, 200, { activity: list.slice(0, limit) });
});

// ------------------------------------------------------------------ settings
route("GET", "/api/settings", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  sendJson(res, 200, { settings: settingsStore });
});
route("POST", "/api/settings", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const b = await readBody(req);
  for (const k of ["offline_minutes", "hdd_warn_pct", "hdd_crit_pct", "av_defs_max_days", "temp_files_warn_mb", "pending_updates_warn", "retention_days"]) {
    if (b?.[k] !== undefined && !isNaN(parseInt(b[k], 10))) settingsStore[k] = Math.max(0, parseInt(b[k], 10));
  }
  if (typeof b?.ping_dvrs === "boolean") settingsStore.ping_dvrs = b.ping_dvrs;
  if (typeof b?.base_url === "string") settingsStore.base_url = b.base_url.trim().slice(0, 100);
  saveSettings();
  logActivity(admin, "settings", "updated alert thresholds / settings");
  sendJson(res, 200, { ok: true, settings: settingsStore });
});

// ------------------------------------------------------------------ demo dataset (clearly labeled)
route("POST", "/api/demo/load", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  let added = { companies: 0, devices: 0 };
  if (!companies.find((c) => c.name.startsWith("DEMO —"))) {
    const mkCompany = (name, color, fields) => {
      const c = { id: randomId(), name, color, status: "active", sites: fields.sites, sites_count: fields.sites.length,
        created: now(), ...fields };
      companies.push(c); added.companies++; return c;
    };
    const c1 = mkCompany("DEMO — Meridian Retail Group", "#6366f1", {
      reg_number: "DEMO-REG-45102", tax_id: "DEMO-TAX-7788", address: "22 Harbor Blvd", city: "Casablanca",
      contact_person: "S. Alaoui", phone: "+212 600 000 001", email: "it@meridian-demo.example",
      notes: "Demo company — sample data only", contract: "Support contract (demo)", sites: ["HQ", "Mall Anfa", "Warehouse"] });
    const c2 = mkCompany("DEMO — Atlas Logistics", "#10b981", {
      reg_number: "DEMO-REG-99231", tax_id: "DEMO-TAX-1122", address: "5 Route de Tanger", city: "Rabat",
      contact_person: "M. Bennani", phone: "+212 600 000 002", email: "ops@atlas-demo.example",
      notes: "Demo company — sample data only", contract: "SLA 24/7 (demo)", sites: ["Depot A", "Depot B"] });
    const hgen = (cpu, ram) => Array.from({ length: 24 }, (_, i) => ({ kind: "agent", cpu_pct: Math.max(2, Math.round(cpu + Math.sin(i / 3) * 8)), ram_pct: ram }));
    const mkPc = (name, c, site, mon, status) => {
      const dev = { id: randomId(), type: "pc", company_id: c.id, site, department: "IT", name: "DEMO " + name,
        hostname: name.toLowerCase(), ip: "10.20." + (c === c1 ? "1" : "2") + "." + (20 + (devicesStore.length % 200)),
        mac: "AA:BB:CC:0" + (devicesStore.length % 10) + ":1F:4" + (devicesStore.length % 9), os: "Windows 11 Pro 23H2",
        vendor: "Dell", model: "OptiPlex 7010", serial: "DEMO-SN-" + randomId().slice(0, 8).toUpperCase(),
        status, monitoring: mon, info: null, alert_state: {}, demo: true,
        agent: { key: randomToken(), enrolled_at: now(), version: "0.9.0-demo" },
        last_sync: status === "online" ? now() - 30000 : now() - 3 * 3600 * 1000, created: now() };
      devicesStore.push(dev); added.devices++;
      if (mon) { evaluateMonitoring(dev); for (const h of hgen(mon.cpu_pct || 10, mon.ram_pct || 40)) pushHistory(dev.id, h); }
      return dev;
    };
    mkPc("WS-ACC-01", c1, "HQ", { cpu_pct: 23, ram_pct: 55, cpu_temp_c: 58, gpu_temp_c: 49, temp_files_mb: 812,
      pending_updates: 0, firewall_enabled: true, uptime_s: 86400 * 4,
      antivirus: { name: "Defender (demo)", status: "active", definitions_days: 0 },
      disks: [{ device: "C:", health: "Healthy", total_gb: 476, used_gb: 210, free_gb: 266, used_pct: 44.1, smart_status: "PASSED" }],
      services: [{ name: "WinDefend", status: "Running", running: true }] }, "online");
    mkPc("WS-POS-12", c1, "Mall Anfa", { cpu_pct: 41, ram_pct: 88, cpu_temp_c: 74, temp_files_mb: 9400,
      pending_updates: 15, firewall_enabled: false, uptime_s: 86400 * 21,
      antivirus: { name: "Defender (demo)", status: "active", definitions_days: 12 },
      disks: [{ device: "C:", health: "Healthy", total_gb: 238, used_gb: 224, free_gb: 14, used_pct: 94.2, smart_status: "PASSED" }],
      services: [{ name: "WinDefend", status: "Running", running: true }] }, "online");
    mkPc("WS-WH-03", c1, "Warehouse", null, "offline");
    mkPc("SRV-DC-01", c2, "Depot A", { cpu_pct: 35, ram_pct: 70, cpu_temp_c: 65, temp_files_mb: 1100,
      pending_updates: 2, firewall_enabled: true, uptime_s: 86400 * 40,
      antivirus: { name: "Defender (demo)", status: "active", definitions_days: 1 },
      disks: [{ device: "C:", health: "Warning", total_gb: 953, used_gb: 500, free_gb: 453, used_pct: 52.5, smart_status: "Reallocated sectors" }] }, "online");
    const mkDvr = (name, c, site, brand, status) => {
      const dev = { id: randomId(), type: "dvr", company_id: c.id, site, department: "Security", name: "DEMO " + name,
        ip: "10.20." + (c === c1 ? "1" : "2") + ".240", brand, model: brand === "hikvision" ? "DS-7608NI-K2 (demo)" : "NVR4108 (demo)",
        serial: "DEMO-" + randomId().slice(0, 10).toUpperCase(), p2p: { serial: "DEMO-P2P-" + randomId().slice(0, 8).toUpperCase(), verify_code: "ABCDEF" },
        username: "admin", status, monitoring: null, info: null, alert_state: {}, agent: null, demo: true,
        last_probe: status === "online" ? now() - 60000 : null, created: now() };
      if (status === "online") {
        dev.info = blankDvrResult();
        dev.info.reachable_http = true;
        dev.info.info = { device_name: name, model: dev.model, serial: dev.serial, firmware: "4.1.20 (demo)", hardware: "D1 (demo)" };
        dev.info.hdd = { supported: true, reason: null, disks: [
          { id: "0", name: "HDD 0", status: "normal", level: "ok", capacity_gb: 4096, free_gb: 2048, used_pct: 50, property: "RW" }] };
        dev.info.cameras = { supported: true, reason: null, channels: [
          { id: "1", name: "Entrance (demo)", status: "online", level: "ok" }, { id: "2", name: "Cash desk (demo)", status: "online", level: "ok" },
          { id: "3", name: "Loading bay (demo)", status: "offline", level: "critical" }] };
        dev.status = "online";
        dev.last_sync = now();
      }
      devicesStore.push(dev); added.devices++;
      if (status === "online") for (const ch of dev.info.cameras.channels)
        if (ch.level === "critical") raiseAlert(dev, "cam_" + ch.id, "critical", "camera", `${dev.name}: camera channel ${ch.id} (${ch.name}) is ${ch.status}`, dev.company_id);
      return dev;
    };
    mkDvr("NVR-HQ", c1, "HQ", "hikvision", "online");
    mkDvr("NVR-DEPOT", c2, "Depot A", "dahua", "offline");
    writeJsonAtomic("companies.json", { companies });
    writeJsonAtomic("devices.json", { devices: devicesStore });
  }
  logActivity(admin, "demo_load", `loaded demo dataset (+${added.companies} companies, +${added.devices} devices)`);
  sendJson(res, 200, { ok: true, ...added });
});
route("POST", "/api/demo/clear", async (req, res) => {
  const admin = requireAdmin(req, res); if (!admin) return;
  const demoCompanyIds = new Set(companies.filter((c) => c.name.startsWith("DEMO —")).map((c) => c.id));
  devicesStore = devicesStore.filter((d) => !d.demo && !demoCompanyIds.has(d.company_id));
  companies = companies.filter((c) => !c.name.startsWith("DEMO —"));
  events = events.filter((e) => !demoCompanyIds.has(e.company_id));
  STORES["devices.json"].devices = devicesStore;
  STORES["companies.json"].companies = companies;
  STORES["events.json"] = events;
  writeJsonAtomic("companies.json", { companies });
  writeJsonAtomic("devices.json", { devices: devicesStore });
  writeJsonAtomic("events.json", events);
  writeJsonAtomic("history.json", history);
  logActivity(admin, "demo_clear", "removed demo dataset");
  sendJson(res, 200, { ok: true, companies: companies.length, devices: devicesStore.length });
});

// ------------------------------------------------------------------ sweep loop
async function sweep() {
  try {
    const cutoff = now() - settingsStore.offline_minutes * 60 * 1000;
    for (const dev of devicesStore) {
      if (dev.type === "pc" && dev.agent?.enrolled_at) {
        if (dev.status !== "offline" && (!dev.last_sync || dev.last_sync < cutoff)) setStatus(dev, "offline");
      }
      if (dev.type === "dvr" && settingsStore.ping_dvrs && dev.ip && !dev.demo) {
        const pg = await ping(dev.ip, 1, 1200).catch(() => ({ online: false }));
        if (pg.online && dev.status !== "online") { dev.status = "online"; dev.last_sync = now(); addEvent("info", "device_online", `${dev.name} responds to ping`, dev); persistSoon("devices.json"); }
        else if (!pg.online && (dev.status === "online" || dev.status === "pending")) { dev.status = "offline"; addEvent("warning", "device_offline", `${dev.name} does not respond to ping`, dev); persistSoon("devices.json"); }
      }
    }
    const cut = now() - settingsStore.retention_days * 86400000;
    if (events.length && events[0].ts < cut) {
      events = events.filter((e) => e.ts >= cut);
      STORES["events.json"] = events;
      writeJsonAtomic("events.json", events);
    }
  } catch (e) { console.error("sweep error:", e.message); }
}
setInterval(sweep, SWEEP_S * 1000);
//<!--__API__-->
// ------------------------------------------------------------------ static
const secrets = readJson("secrets.json", {});
if (!secrets.sessionSecret) secrets.sessionSecret = crypto.randomBytes(32).toString("hex");
writeJsonAtomic("secrets.json", secrets);
const SESSION_SECRET = process.env.SESSION_SECRET || secrets.sessionSecret;

const INDEX_HTML = path.join(__dirname, "index.html");
const server = http.createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, "http://x").pathname);
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = r.rx.exec(pathname);
      if (m) {
        const params = {};
        r.names.forEach((n, i) => params[n] = m[i + 1]);
        await r.handler(req, res, params);
        return;
      }
    }
    if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      return res.end(fs.readFileSync(INDEX_HTML));
    }
    sendJson(res, 404, { error: "not found" });
  } catch (e) {
    console.error("request error:", e);
    if (!res.headersSent) sendJson(res, 500, { error: "internal error: " + e.message });
  }
});
server.listen(PORT, HOST, () => {
  console.log(`ITIMS Admin listening on http://${HOST}:${PORT}`);
  console.log(`Data directory: ${DATA_DIR}`);
});
sweep();

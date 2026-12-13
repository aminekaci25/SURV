#!/usr/bin/env node
/**
 * Network & CCTV Monitor — Node.js / Docker edition
 *
 * - Monitors network devices, DVRs, NVRs (ping, TCP, Hikvision ISAPI, Dahua CGI, ONVIF)
 * - Admin / User roles (scrypt password hashing, HMAC-signed session cookies)
 * - Outbound alerts to n8n webhook; inbound REST API secured by API key (LibreChat-ready)
 * - Only real probe results are shown; unsupported features are clearly marked
 *
 * Environment variables: see README-MODIFICATIONS.md
 */
import http from "node:http";
import https from "node:https";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import net from "node:net";
import dns from "node:dns";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { lookup as dnsLookup } from "node:dns";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ----------------------------------------------------------------- config
const PORT = parseInt(process.env.PORT || "3000", 10);
const HOST = process.env.HOST || "0.0.0.0";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || "admin").trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";            // initial password, hashed on first start
const SESSION_TTL_H = parseInt(process.env.SESSION_TTL_HOURS || "12", 10);
const N8N_WEBHOOK_URL = process.env.N8N_WEBHOOK_URL || "";          // default; editable in Settings
const N8N_WEBHOOK_TOKEN = process.env.N8N_WEBHOOK_TOKEN || "";
const PING_COUNT = parseInt(process.env.PING_COUNT || "2", 10);
const PING_TIMEOUT_MS = parseInt(process.env.PING_TIMEOUT_MS || "2000", 10);
const HTTP_TIMEOUT_S = parseInt(process.env.HTTP_TIMEOUT_S || "8", 10);

fs.mkdirSync(DATA_DIR, { recursive: true });
const file = (n) => path.join(DATA_DIR, n);

// ------------------------------------------------------------ tiny helpers
const now = () => Date.now();
const randomId = () => crypto.randomBytes(8).toString("hex");

function readJson(name, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file(name), "utf8"));
  } catch {
    return fallback;
  }
}
function writeJsonAtomic(name, obj) {
  const p = file(name);
  const tmp = p + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj));
  fs.renameSync(tmp, p);
}

// ------------------------------------------------------------ secret store
const secrets = readJson("secrets.json", {});
if (!secrets.sessionSecret) {
  secrets.sessionSecret = crypto.randomBytes(32).toString("hex");
}
if (!secrets.apiKey) {
  secrets.apiKey = "nmc_" + crypto.randomBytes(24).toString("hex");
}
writeJsonAtomic("secrets.json", secrets);
const SESSION_SECRET = process.env.SESSION_SECRET || secrets.sessionSecret;
const INTEGRATION_API_KEY = process.env.INTEGRATION_API_KEY || secrets.apiKey;

// --------------------------------------------------------- password hashing
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}
function verifyPassword(password, salt, expectedHash) {
  try {
    const h = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(h, Buffer.from(expectedHash, "hex"));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- users
const users = readJson("users.json", null);
if (!users || !Array.isArray(users.users) || users.users.length === 0) {
  if (!ADMIN_PASSWORD) {
    console.error("FATAL: no users found and ADMIN_PASSWORD is not set.");
    console.error("Start with:  docker run -e ADMIN_PASSWORD='StrongPass123' ...");
    process.exit(1);
  }
  const { salt, hash } = hashPassword(ADMIN_PASSWORD);
  const seed = {
    users: [{
      id: randomId(), username: ADMIN_USERNAME, salt, hash,
      role: "admin", created: now(), mustChange: false,
    }],
  };
  writeJsonAtomic("users.json", seed);
  console.log(`Seeded initial admin user "${ADMIN_USERNAME}" from ADMIN_PASSWORD env var.`);
}
const usersStore = readJson("users.json", { users: [] });

function saveUsers() { writeJsonAtomic("users.json", usersStore); }
function findUser(name) {
  return usersStore.users.find((u) => u.username === name);
}
function findUserById(id) {
  return usersStore.users.find((u) => u.id === id);
}

// ---------------------------------------------------------------- sessions
function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return body + "." + sig;
}
function verifySession(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expect = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < now()) return null;
    return payload;
  } catch {
    return null;
  }
}
function createSessionCookie(user) {
  const payload = { uid: user.id, u: user.username, r: user.role, exp: now() + SESSION_TTL_H * 3600 * 1000 };
  return "session=" + signSession(payload) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + SESSION_TTL_H * 3600;
}

// -------------------------------------------------------------- settings
const DEFAULT_SETTINGS = {
  interval_default: 60,
  dvr_interval_default: 300,
  offline_fail_threshold: 2,
  online_ok_threshold: 2,
  hdd_warn_pct: 80,
  hdd_crit_pct: 90,
  renotify_minutes: 30,
  sample_retention_days: 30,
  notify: {
    n8n_enabled: Boolean(N8N_WEBHOOK_URL),
    n8n_webhook_url: N8N_WEBHOOK_URL,
    n8n_token: N8N_WEBHOOK_TOKEN,
    min_severity: "info",
  },
};
const settingsStore = { ...DEFAULT_SETTINGS, ...(readJson("config.json", {}).settings || {}) };
settingsStore.notify = { ...DEFAULT_SETTINGS.notify, ...((readJson("config.json", {}).settings || {}).notify || {}) };

const devicesStore = readJson("config.json", { devices: [] }).devices || [];

function saveSettings() {
  writeJsonAtomic("config.json", { settings: settingsStore, devices: devicesStore });
}
function saveDevices() {
  writeJsonAtomic("config.json", { settings: settingsStore, devices: devicesStore });
}

// ----------------------------------------------------------- event history
const MAX_EVENTS = 5000;
const MAX_SAMPLES = 20000;
let events = readJson("events.json", []);
let samples = readJson("samples.json", []);

function addEvent(severity, category, message, deviceId = null, deviceName = null) {
  events.push({ id: randomId(), ts: now(), device_id: deviceId, device_name: deviceName, severity, category, message });
  if (events.length > MAX_EVENTS) events = events.slice(-MAX_EVENTS);
  persistSoon("events.json");
}
function addSample(deviceId, online, latencyMs, lossPct) {
  samples.push({ ts: now(), device_id: deviceId, online: online ? 1 : 0, latency_ms: latencyMs, loss_pct: lossPct });
  if (samples.length > MAX_SAMPLES) samples = samples.slice(-MAX_SAMPLES);
  persistSoon("samples.json");
}
const persistTimers = {};
function persistSoon(name) {
  if (persistTimers[name]) return;
  persistTimers[name] = setTimeout(() => {
    persistTimers[name] = null;
    if (name === "events.json") writeJsonAtomic("events.json", events);
    if (name === "samples.json") writeJsonAtomic("samples.json", samples);
    if (name === "activity.json") writeJsonAtomic("activity.json", activityLog);
  }, 1500);
}

// ------------------------------------------------------------ activity log
const MAX_ACTIVITY = 3000;
let activityLog = readJson("activity.json", []);
function logActivity(user, action, detail = "") {
  activityLog.push({
    id: randomId(), ts: now(),
    username: user?.username || "system", role: user?.role || "system",
    action, detail: String(detail || "").slice(0, 500),
  });
  if (activityLog.length > MAX_ACTIVITY) activityLog = activityLog.slice(-MAX_ACTIVITY);
  persistSoon("activity.json");
}

// --------------------------------------------- login rate limiting (security)
const loginAttempts = new Map(); // key -> { count, lockUntil }
const LOGIN_MAX_FAILS = 5;
const LOGIN_LOCK_MS = 60 * 1000;
function loginBlocked(key) {
  const a = loginAttempts.get(key);
  return a && a.lockUntil > now();
}
function loginFail(key) {
  const a = loginAttempts.get(key) || { count: 0, lockUntil: 0 };
  a.count += 1;
  if (a.count >= LOGIN_MAX_FAILS) { a.lockUntil = now() + LOGIN_LOCK_MS; a.count = 0; }
  loginAttempts.set(key, a);
}
function loginOk(key) { loginAttempts.delete(key); }

function deviceStats(deviceId, hours = 24) {
  const since = now() - hours * 3600 * 1000;
  const rows = samples.filter((s) => s.device_id === deviceId && s.ts >= since);
  if (!rows.length) return { hours, samples: 0, uptime_pct: null, avg_latency_ms: null, avg_loss_pct: null };
  const up = rows.filter((r) => r.online).length;
  const lat = rows.map((r) => r.latency_ms).filter((v) => v != null);
  return {
    hours,
    samples: rows.length,
    uptime_pct: Math.round((up * 10000) / rows.length) / 100,
    avg_latency_ms: lat.length ? Math.round((lat.reduce((a, b) => a + b, 0) / lat.length) * 10) / 10 : null,
    avg_loss_pct: Math.round((rows.reduce((a, r) => a + (r.loss_pct || 0), 0) / rows.length) * 10) / 10,
  };
}

// ================================================================= PROBES
// ------------------------------------------------------------------- ping
function ping(host, count = PING_COUNT, timeoutMs = PING_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const args = process.platform === "win32"
      ? ["-n", String(count), "-w", String(timeoutMs), host]
      : ["-c", String(count), "-W", String(Math.max(1, Math.round(timeoutMs / 1000))), host];
    let out = "";
    const child = spawn("ping", args, { windowsHide: true });
    child.stdout.on("data", (d) => (out += d.toString()));
    child.stderr.on("data", (d) => (out += d.toString()));
    const to = setTimeout(() => child.kill(), (count * timeoutMs) / 1000 + 6000);
    child.on("close", () => {
      clearTimeout(to);
      const replies = (out.match(/[tT][tT][lL]\s*[=:]/g) || []).length;
      const times = [...out.matchAll(/time[=<]\s*([\d.]+)\s*ms/gi)].map((m) => parseFloat(m[1]));
      const lossPct = Math.max(0, ((count - replies) / count) * 100);
      resolve({
        ok: replies > 0,
        latency_ms: times.length ? Math.min(...times) : null,
        loss_pct: Math.round(lossPct * 10) / 10,
        error: replies > 0 ? null : `no reply (${Math.round(lossPct)}% loss)`,
      });
    });
    child.on("error", (e) => resolve({ ok: false, latency_ms: null, loss_pct: 100, error: "ping: " + e.message }));
  });
}

function tcpOpen(host, port, timeout = 3000) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, timeout });
    const done = (v) => { try { s.destroy(); } catch {} resolve(v); };
    s.on("connect", () => done(true));
    s.on("timeout", () => done(false));
    s.on("error", () => done(false));
  });
}

// ----------------------------------------------- minimal HTTP digest auth
function parseAuthHeader(h) {
  const out = {};
  const re = /(\w+)=(?:"([^"]*)"|([^\s,]+))/g;
  let m;
  while ((m = re.exec(h))) out[m[1].toLowerCase()] = m[2] ?? m[3];
  return out;
}
function md5hex(s) { return crypto.createHash("md5").update(s).digest("hex"); }

async function fetchWithDigest(url, { username = "", password = "", timeoutS = HTTP_TIMEOUT_S, headers = {}, signal } = {}) {
  const ctrl = signal ? null : new AbortController();
  const to = ctrl ? setTimeout(() => ctrl.abort(), timeoutS * 1000) : null;
  try {
    const h1 = { ...headers };
    let res = await fetch(url, { headers: h1, signal: signal || ctrl.signal });
    if (res.status !== 401 || !username) return res;
    const www = res.headers.get("www-authenticate") || "";
    if (!/^digest/i.test(www)) return res;
    const p = parseAuthHeader(www);
    const nc = "00000001";
    const cnonce = crypto.randomBytes(8).toString("hex");
    const ha1 = md5hex(`${username}:${p.realm}:${password}`);
    const ha2 = md5hex(`GET:${new URL(url).pathname}${new URL(url).search}`);
    let resp;
    if ((p.qop || "").toLowerCase().startsWith("auth")) {
      resp = md5hex(`${ha1}:${p.nonce}:${nc}:${cnonce}:${p.qop}:${ha2}`);
    } else {
      resp = md5hex(`${ha1}:${p.nonce}:${ha2}`);
    }
    const auth =
      `Digest username="${username}", realm="${p.realm}", nonce="${p.nonce}", uri="${new URL(url).pathname}${new URL(url).search}", ` +
      `response="${resp}"` +
      (p.opaque ? `, opaque="${p.opaque}"` : "") +
      (p.qop ? `, qop=${p.qop}, nc=${nc}, cnonce="${cnonce}"` : "") +
      (p.algorithm ? `, algorithm=${p.algorithm}` : "");
    res = await fetch(url, { headers: { ...h1, Authorization: auth }, signal: signal || ctrl.signal });
    return res;
  } finally {
    if (to) clearTimeout(to);
  }
}

// ------------------------------------------------- tolerant XML utilities
function xmlTagText(xml, tag) {
  const m = xml.match(new RegExp(`<[^>]*?${tag}[^>]*>([^<]*)<`, "i"));
  return m ? m[1].trim() : null;
}
function xmlBlocks(xml, tag) {
  const blocks = [];
  const re = new RegExp(`<[^>]*?${tag}[^>]*?>((?:(?!<[^>]*?/?${tag}[^>]*?>)[\\s\\S])*)<[^>]*?/${tag}>`, "gi");
  let m;
  while ((m = re.exec(xml))) blocks.push(m[1]);
  return blocks;
}

// ------------------------------------------------------------- HDD helper
function makeDisk(id, name, statusRaw, capacityMb, freeMb, prop) {
  const capGb = capacityMb ? Math.round((capacityMb / 1024) * 10) / 10 : null;
  const freeGb = freeMb != null ? Math.round((freeMb / 1024) * 10) / 10 : null;
  const usedPct = capacityMb && freeMb != null && capacityMb > 0
    ? Math.round(((capacityMb - freeMb) / capacityMb) * 1000) / 10 : null;
  const s = (statusRaw || "").toLowerCase();
  let level = "unknown";
  if (/(error|fail|critical|abnormal|damaged)/.test(s) || /(no disk|absent|missing|notexist|not exist)/.test(s)) level = "critical";
  else if (/(unformat|readonly|read-only|sleep)/.test(s)) level = "warning";
  else if (usedPct != null || /^(ok|normal|working|ready|exist)$/.test(s)) level = "ok";
  return {
    id, name: name || (id ? "HDD " + id : "HDD"), status: statusRaw || "unknown", level,
    capacity_gb: capGb, free_gb: freeGb, used_pct: usedPct, property: prop,
  };
}
const numOrNull = (v) => { const n = parseFloat(v); return isNaN(n) ? null : n; };

function blankDvrResult() {
  return {
    reachable_http: false, error: null, info: {}, detected_brand: null,
    hdd: { supported: false, reason: "not retrieved", disks: [] },
    cameras: { supported: false, reason: "not retrieved", channels: [] },
    recording: { supported: false, reason: "not retrieved", recording_channels: null, total_channels: null },
    temperature: { supported: false, reason: "not retrieved", value_c: null },
  };
}

// ---------------------------------------------------------- Hikvision ISAPI
async function hikvisionProbe(device, password) {
  const base = `http://${device.ip}:${device.http_port || 80}`;
  const user = device.username || "";
  const out = blankDvrResult();

  try {
    const res = await fetchWithDigest(`${base}/ISAPI/System/deviceInfo`, { username: user, password });
    if (res.status === 200) {
      out.reachable_http = true;
      const xml = await res.text();
      for (const [k, tags] of Object.entries({
        device_name: ["deviceName"], model: ["deviceModel", "model"], serial: ["deviceSerialNumber", "serialNumber"],
        firmware: ["firmwareVersion"], type: ["deviceType"],
      })) {
        for (const t of tags) { const v = xmlTagText(xml, t); if (v) { out.info[k] = v; break; } }
      }
    } else if (res.status === 401 || res.status === 403) {
      out.error = `authentication failed (HTTP ${res.status})`; return out;
    } else {
      out.error = `ISAPI deviceInfo HTTP ${res.status}`; return out;
    }
  } catch (e) {
    out.error = "connection error: " + e.message; return out;
  }

  // HDD
  try {
    const res = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/Storage/hdd`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const disks = xmlBlocks(xml, "HDD").map((b) => {
        let status = xmlTagText(b, "hddStatus") || xmlTagText(b, "status");
        const err = xmlTagText(b, "errorStatus");
        if (err && err.toUpperCase() !== "NOERROR") status = err;
        return makeDisk(xmlTagText(b, "id"), null, status,
          numOrNull(xmlTagText(b, "capacity")), numOrNull(xmlTagText(b, "freeSpace")), xmlTagText(b, "property"));
      }).filter((d) => d.id != null || d.status !== "unknown");
      if (disks.length) out.hdd = { supported: true, reason: null, disks };
      else out.hdd = { supported: false, reason: "device answered but reported no HDD entries (no disks installed or not an NVR)", disks: [] };
    } else {
      out.hdd = { supported: false, reason: `ISAPI Storage/hdd not answered (HTTP ${res.status})`, disks: [] };
    }
  } catch (e) {
    out.hdd = { supported: false, reason: "query failed: " + e.message, disks: [] };
  }

  // camera channels
  try {
    const res = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/InputProxy/channels/status`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      const chans = xmlBlocks(xml, "InputProxyChannelStatus").map((b) => {
        const status = xmlTagText(b, "proxyChannelStatus") || xmlTagText(b, "status") || "unknown";
        const sl = status.toLowerCase();
        return {
          id: xmlTagText(b, "id"), name: xmlTagText(b, "name") || null, status,
          level: sl.includes("online") ? "ok" : sl.includes("offline") ? "critical" : "unknown",
        };
      });
      if (chans.length) out.cameras = { supported: true, reason: null, channels: chans };
      else out.cameras = { supported: false, reason: "device answered but reported no channel status", channels: [] };
    } else {
      out.cameras = { supported: false, reason: `channel status endpoint not answered (HTTP ${res.status}) - firmware may not support it`, channels: [] };
    }
  } catch (e) {
    out.cameras = { supported: false, reason: "query failed: " + e.message, channels: [] };
  }

  // recording
  try {
    const res = await fetchWithDigest(`${base}/ISAPI/ContentMgmt/recordControl/channels/status`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      let rec = 0, total = 0;
      for (const b of [...xmlBlocks(xml, "RecordChannelStatus"), ...xmlBlocks(xml, "ChannelStatus")]) {
        const id = xmlTagText(b, "id");
        if (id == null) continue;
        total++;
        const status = (xmlTagText(b, "recordingStatus") || xmlTagText(b, "status") || "").toLowerCase();
        if ((status.includes("recording") && !status.includes("not")) || ["on", "start", "started", "true"].includes(status)) rec++;
      }
      if (total) out.recording = { supported: true, reason: null, recording_channels: rec, total_channels: total };
      else out.recording = { supported: false, reason: "device answered but reported no channel status", recording_channels: null, total_channels: null };
    } else {
      out.recording = { supported: false, reason: `recording status endpoint not answered (HTTP ${res.status})`, recording_channels: null, total_channels: null };
    }
  } catch (e) {
    out.recording = { supported: false, reason: "query failed: " + e.message, recording_channels: null, total_channels: null };
  }

  // temperature (only if device exposes it)
  try {
    const res = await fetchWithDigest(`${base}/ISAPI/System/deviceInfo`, { username: user, password });
    const xml = await res.text();
    for (const t of ["temperature", "deviceTemperature", "cpuTemperature"]) {
      const v = xmlTagText(xml, t);
      if (v) {
        const n = parseFloat(v.replace(/[^0-9.\-]/g, ""));
        if (!isNaN(n)) { out.temperature = { supported: true, reason: null, value_c: n }; break; }
      }
    }
    if (!out.temperature.supported) out.temperature = { supported: false, reason: "temperature not exposed by this device via ISAPI", value_c: null };
  } catch {
    out.temperature = { supported: false, reason: "temperature not exposed by this device via ISAPI", value_c: null };
  }
  return out;
}

// -------------------------------------------------------------- Dahua CGI
async function dahuaProbe(device, password) {
  const base = `http://${device.ip}:${device.http_port || 80}`;
  const user = device.username || "";
  const out = blankDvrResult();

  try {
    const res = await fetchWithDigest(`${base}/cgi-bin/magicBox.cgi?action=getSystemInfo`, { username: user, password });
    if (res.status === 200) {
      const xml = await res.text();
      out.reachable_http = true;
      for (const [k, tags] of Object.entries({
        model: ["deviceType", "model"], serial: ["serialNumber"], firmware: ["softwareVersion", "firmwareVersion"],
        device_name: ["deviceName"],
      })) {
        for (const t of tags) { const v = xmlTagText(xml, t); if (v) { out.info[k] = v; break; } }
      }
    } else if (res.status === 401 || res.status === 403) {
      out.error = `authentication failed (HTTP ${res.status})`; return out;
    } else {
      out.error = `magicBox.cgi HTTP ${res.status}`; return out;
    }
  } catch (e) {
    out.error = "connection error: " + e.message; return out;
  }

  // HDD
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
      if (disks.length) out.hdd = { supported: true, reason: null, disks };
      else out.hdd = { supported: false, reason: "device answered but reported no HDD entries (no disks installed)", disks: [] };
    } else {
      out.hdd = { supported: false, reason: `storage.cgi not answered (HTTP ${res.status})`, disks: [] };
    }
  } catch (e) {
    out.hdd = { supported: false, reason: "query failed: " + e.message, disks: [] };
  }

  // video loss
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
      if (chans.length) out.cameras = { supported: true, reason: null, channels: chans };
      else out.cameras = { supported: false, reason: "device answered but reported no channel status", channels: [] };
    } else {
      out.cameras = { supported: false, reason: `video-loss endpoint not answered (HTTP ${res.status}) - model may not support it`, channels: [] };
    }
  } catch (e) {
    out.cameras = { supported: false, reason: "query failed: " + e.message, channels: [] };
  }

  out.recording = { supported: false, reason: "no reliable recording-status endpoint in Dahua HTTP API (this build)", recording_channels: null, total_channels: null };
  out.temperature = { supported: false, reason: "temperature not exposed by Dahua HTTP API (this build)", value_c: null };
  return out;
}

// ------------------------------------------------------------------ ONVIF
function onvifEnvelope(username, password) {
  const nonce = crypto.randomBytes(16);
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const digest = crypto.createHash("sha1")
    .update(Buffer.concat([nonce, Buffer.from(created), Buffer.from(password)]))
    .digest("base64");
  return `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header>` +
    `<Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">` +
    `<UsernameToken><Username>${username}</Username>` +
    `<Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">${digest}</Password>` +
    `<Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">${nonce.toString("base64")}</Nonce>` +
    `<Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">${created}</Created>` +
    `</UsernameToken></Security></s:Header>` +
    `<s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`;
}

async function onvifProbe(device, password) {
  const base = `http://${device.ip}:${device.http_port || 80}`;
  const out = blankDvrResult();
  out.hdd = { supported: false, reason: "ONVIF does not expose HDD health/status", disks: [] };
  out.cameras = { supported: false, reason: "ONVIF device-info does not expose NVR channel status (this build)", channels: [] };
  out.recording = { supported: false, reason: "ONVIF device-info does not expose recording status (this build)", recording_channels: null, total_channels: null };
  out.temperature = { supported: false, reason: "ONVIF device-info does not expose temperature", value_c: null };
  try {
    const res = await fetchWithDigest(`${base}/onvif/device_service`, {
      username: device.username || "", password,
      headers: { "Content-Type": "application/soap+xml; charset=utf-8" },
    });
    if (res.status === 200) {
      out.reachable_http = true;
      const xml = await res.text();
      for (const [k, t] of Object.entries({ model: "Model", serial: "SerialNumber", firmware: "FirmwareVersion", device_name: "Manufacturer" })) {
        const v = xmlTagText(xml, t);
        if (v) out.info[k] = v;
      }
    } else if (res.status === 401 || res.status === 403) {
      out.error = `ONVIF authentication failed (HTTP ${res.status})`;
    } else {
      out.error = `ONVIF service not answered (HTTP ${res.status})`;
    }
  } catch (e) {
    out.error = "ONVIF connection error: " + e.message;
  }
  return out;
}

async function probeDvr(device, password) {
  const brand = (device.brand || "auto").toLowerCase();
  if (brand === "hikvision") return hikvisionProbe(device, password);
  if (brand === "dahua") return dahuaProbe(device, password);
  if (brand === "onvif") return onvifProbe(device, password);
  for (const [fn, b] of [[hikvisionProbe, "hikvision"], [dahuaProbe, "dahua"], [onvifProbe, "onvif"]]) {
    const res = await fn(device, password);
    if (res.reachable_http) { res.detected_brand = b; return res; }
  }
  const res = await hikvisionProbe(device, password);
  res.error = res.error || `device did not answer ISAPI, Dahua CGI or ONVIF on port ${device.http_port || 80}`;
  return res;
}

// -------------------------------------------------------------- discovery
function localIp() {
  const ifs = os.networkInterfaces();
  for (const list of Object.values(ifs)) {
    for (const i of list || []) {
      if (i.family === "IPv4" && !i.internal) return i.address;
    }
  }
  return "127.0.0.1";
}

function arpTable() {
  return new Promise((resolve) => {
    const child = spawn("arp", ["-a"], { windowsHide: true });
    let out = "";
    child.stdout.on("data", (d) => (out += d.toString()));
    child.on("close", () => {
      const map = {};
      for (const m of out.matchAll(/(\d+\.\d+\.\d+\.\d+)\s+(?:at\s+)?([0-9a-fA-F:-]{12,17})/g)) {
        const mac = m[2].toLowerCase().replace(/-/g, ":");
        if (mac.replace(/:/g, "") !== "000000000000") map[m[1]] = mac;
      }
      resolve(map);
    });
    child.on("error", () => resolve({}));
  });
}

const discovery = {
  running: false, progress: 0, results: [], error: null,
  status() { return { running: this.running, progress: this.progress, results: this.results, error: this.error }; },
  start(cidr) {
    if (this.running) return { ok: false, message: "scan already running" };
    this.running = true; this.progress = 0; this.results = []; this.error = null;
    const base = cidr || localIp() + "/24";
    const [netIp, bits] = base.split("/");
    const size = Math.min(1024, 2 ** (32 - parseInt(bits || "24", 10)));
    const startIp = ipToInt(netIp.split(".").map(Number).reduce((a, o, i) => a + (o << (24 - 8 * i)), 0) >>> 0);
    const start = startIp + 1, end = startIp + size - 1;
    (async () => {
      const found = new Map();
      let done = 0;
      const tasks = [];
      for (let ip = start; ip <= end; ip++) tasks.push(intToIp(ip));
      const CONC = 80;
      let idx = 0;
      await Promise.all(Array.from({ length: CONC }, async () => {
        while (idx < tasks.length && this.running) {
          const ip = tasks[idx++];
          const r = await ping(ip, 1, 800);
          if (r.ok) found.set(ip, { ip, online: true, latency_ms: r.latency_ms, mac: null, hostname: null });
          done++;
          this.progress = Math.round((done * 100) / tasks.length);
        }
      }));
      if (!this.running) { this.running = false; return; }
      const arp = await arpTable();
      for (const [ip, mac] of Object.entries(arp)) {
        if (!found.has(ip)) found.set(ip, { ip, online: false, latency_ms: null, mac: null, hostname: null });
        found.get(ip).mac = mac;
      }
      for (const r of found.values()) {
        r.hostname = await new Promise((res) => dns.reverse(r.ip).then((h) => res(h[0])).catch(() => res(null)));
      }
      this.results = [...found.values()].sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));
      this.progress = 100;
      this.running = false;
    })().catch((e) => { this.error = e.message; this.running = false; });
    return { ok: true, message: "scan started" };
  },
};
function ipToInt(n) { return n >>> 0; }
function intToIp(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }

// ================================================================= ENGINE
const engine = {
  state: new Map(),        // device_id -> public state
  timers: new Map(),       // device_id -> timeout handle
  activeAlerts: new Map(), // dedup key -> alert
  lastRecording: new Map(),
  loggedUnsupported: new Set(),
  started: now(),
  stopped: false,

  start() {
    this.stopped = false;
    for (const dev of devicesStore) this.ensureMonitor(dev);
    if (!engine._maintenance) {
      engine._maintenance = setInterval(() => {
        const cutoff = now() - settingsStore.sample_retention_days * 86400 * 1000;
        events = events.filter((e) => e.ts >= cutoff);
        samples = samples.filter((s) => s.ts >= cutoff);
        writeJsonAtomic("events.json", events);
        writeJsonAtomic("samples.json", samples);
      }, 6 * 3600 * 1000);
    }
  },

  stopAll() {
    this.stopped = true;
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
  },

  ensureMonitor(dev) {
    if (!this.state.has(dev.id)) {
      this.state.set(dev.id, newState(dev));
      setTimeout(() => this.probeDevice(dev).catch(() => {}), 500);
    }
  },

  async probeDevice(dev) {
    try {
      await this._probe(dev);
    } finally {
      if (!this.stopped) {
        const interval = Math.max(5, parseInt(dev.interval || settingsStore.interval_default, 10)) * 1000;
        this.timers.set(dev.id, setTimeout(() => this.probeDevice(dev).catch(() => {}), interval));
      }
    }
  },

  async _probe(dev) {
    const s = settingsStore;
    const st = this.state.get(dev.id) || newState(dev);
    this.state.set(dev.id, st);
    st.name = dev.name; st.location = dev.location || ""; st.client = dev.client || "";

    const res = await ping(dev.ip);
    let tcpRes = null;
    let alive = res.ok;
    const needsTcp = (dev.check_tcp_ports || []).length > 0 &&
      (["dvr", "nvr", "camera"].includes(dev.type) || !alive);
    if (needsTcp) {
      tcpRes = {};
      for (const p of dev.check_tcp_ports || []) tcpRes[p] = await tcpOpen(dev.ip, p);
      st.tcp = tcpRes;
      alive = alive || Object.values(tcpRes).some(Boolean);
    }

    st.last_check = now();
    if (res.ok) {
      st.latency_ms = res.latency_ms; st.loss_pct = res.loss_pct; st.last_error = null;
    } else {
      st.latency_ms = null;
      st.loss_pct = alive ? null : 100;
      st.last_error = res.error || (tcpRes ? "TCP " + (Object.values(tcpRes).some(Boolean) ? "open" : "closed") : res.error);
    }

    const prev = st.status;
    if (alive) {
      st.consec_fail = 0;
      st.consec_ok = (st.consec_ok || 0) + 1;
      const need = s.online_ok_threshold;
      const canGoOnline = prev === "pending" || st.consec_ok >= need;
      st.status = canGoOnline
        ? (res.ok ? "online" : "online (ICMP blocked, TCP ok)")
        : prev;
    } else {
      st.consec_ok = 0;
      st.consec_fail = (st.consec_fail || 0) + 1;
      st.status = st.consec_fail >= s.offline_fail_threshold ? "offline" : prev;
    }

    addSample(dev.id, alive, res.ok ? res.latency_ms : null, res.ok ? res.loss_pct : 100);

    const wasOnline = String(prev).startsWith("online");
    const wasOffline = prev === "offline";
    const onlineNow = String(st.status).startsWith("online");
    const offlineNow = st.status === "offline";

    if (wasOnline && offlineNow) {
      if (dev.alert_when_offline !== false) {
        raiseAlert(engine, `offline:${dev.id}`, "critical", "device_offline",
          `${dev.name} (${dev.ip}) is OFFLINE - ${res.error || "no reply"}`, dev);
      } else {
        addEvent("warning", "device_offline", `${dev.name} (${dev.ip}) is offline (alerting disabled for this device)`, dev.id, dev.name);
      }
    } else if (offlineNow && prev === "pending" && dev.alert_when_offline !== false) {
      raiseAlert(engine, `offline:${dev.id}`, "critical", "device_offline",
        `${dev.name} (${dev.ip}) is OFFLINE (no reply since it was added)`, dev);
    }
    if (wasOffline && onlineNow) {
      resolveAlert(engine, `offline:${dev.id}`, dev, `${dev.name} (${dev.ip}) is back ONLINE`);
      addEvent("info", "device_online", `${dev.name} (${dev.ip}) is back online`, dev.id, dev.name);
    }
    if (res.ok && res.loss_pct >= 50) {
      raiseAlert(engine, `loss:${dev.id}`, "warning", "device_offline",
        `${dev.name} (${dev.ip}) high packet loss: ${res.loss_pct}%`, dev);
    } else if (res.ok) {
      resolveAlert(engine, `loss:${dev.id}`);
    }

    // DVR / NVR detail checks on their own slower schedule
    if (["dvr", "nvr"].includes(dev.type) && alive) {
      const interval = Math.max(30, parseInt(dev.dvr_interval || s.dvr_interval_default, 10)) * 1000;
      if (!st.last_dvr_check || now() - st.last_dvr_check >= interval) {
        st.last_dvr_check = now();
        const creds = readJson("secrets.json", {});
        const password = (dev._pw && dev._pw[dev.id]) || devicePasswords.get(dev.id) || "";
        const r = await probeDvr(dev, password);
        applyDvrResult(engine, dev, st, r);
      }
    }
  },

  applyConfig() {
    const ids = new Set(devicesStore.map((d) => d.id));
    for (const [id, t] of this.timers) {
      if (!ids.has(id)) { clearTimeout(t); this.timers.delete(id); this.state.delete(id); this.lastRecording.delete(id); }
    }
    for (const dev of devicesStore) this.ensureMonitor(dev);
  },

  requestCheck(deviceId) {
    const dev = devicesStore.find((d) => d.id === deviceId);
    if (!dev) return false;
    this.probeDevice(dev).catch(() => {});
    return true;
  },

  summary() {
    const devices = [...this.state.values()];
    const alerts = [...this.activeAlerts.values()].map(publicAlert)
      .sort((a, b) => ({ critical: 0, warning: 1, info: 2 })[a.severity] - ({ critical: 0, warning: 1, info: 2 })[b.severity]);
    const online = devices.filter((d) => String(d.status).startsWith("online")).length;
    const offline = devices.filter((d) => d.status === "offline").length;
    const dvrTotal = devices.filter((d) => ["dvr", "nvr"].includes(d.type)).length;
    const hdd = { ok: 0, warning: 0, critical: 0, unsupported: 0, unknown: 0 };
    for (const d of devices) {
      if (!["dvr", "nvr"].includes(d.type)) continue;
      if (d.hdd && d.hdd.state) hdd[d.hdd.state] = (hdd[d.hdd.state] || 0) + 1;
      else if (d.unsupported && d.unsupported["HDD status"]) hdd.unsupported++;
      else hdd.unknown++;
    }
    return {
      total_devices: devices.length, online, offline, dvr_total: dvrTotal,
      active_warnings: alerts.filter((a) => a.severity !== "info").length,
      critical_active: alerts.filter((a) => a.severity === "critical").length,
      hdd, alerts,
      devices_alerting: new Set(alerts.map((a) => a.device_id).filter(Boolean)).size,
    };
  },
};

function newState(dev) {
  return {
    id: dev.id, name: dev.name, ip: dev.ip, type: dev.type || "generic",
    brand: dev.brand || "auto", location: dev.location || "", client: dev.client || "",
    interval: dev.interval || null, status: "pending", latency_ms: null, loss_pct: null,
    last_check: null, info: {}, hdd: null, cameras: null, recording: null,
    temperature: null, tcp: {}, last_error: null, unsupported: {}, detected_brand: null,
    alert_when_offline: dev.alert_when_offline !== false,
  };
}

function publicAlert(a) {
  const parts = a.key.split(":");
  return {
    severity: a.severity, category: a.category, message: a.message,
    since: a.since, device_id: parts[1] || null,
  };
}

function raiseAlert(eng, key, severity, category, message, dev) {
  const existing = eng.activeAlerts.get(key);
  if (existing) {
    const ren = settingsStore.renotify_minutes * 60 * 1000;
    if (now() - existing.last_notify >= ren) {
      existing.last_notify = now();
      existing.count++;
      notifyChannels(severity, message);
      addEvent(severity, category, `${message} (repeat ${existing.count})`, dev?.id, dev?.name);
    }
    return;
  }
  eng.activeAlerts.set(key, { key, severity, category, message, since: now(), last_notify: now(), count: 1 });
  addEvent(severity, category, message, dev?.id, dev?.name);
  notifyChannels(severity, message);
}

function resolveAlert(eng, key, dev = null, note = null) {
  const alert = eng.activeAlerts.get(key);
  if (!alert) return;
  eng.activeAlerts.delete(key);
  const msg = note || `${dev?.name || "Device"} recovered: ${alert.message}`;
  addEvent("info", "resolved", msg, dev?.id || null, dev?.name || null);
  if (dev) notifyChannels("info", msg);
}

// -------------------------------------------------------- DVR result eval
function applyDvrResult(eng, dev, st, res) {
  const s = settingsStore;
  st.detected_brand = res.detected_brand;
  if (!res.reachable_http) {
    st.last_error = res.error;
    raiseAlert(eng, `dvrhttp:${dev.id}`, "warning", "dvr_unreachable",
      `${dev.name} (${dev.ip}) is pingable but its management service is not answering: ${res.error}`, dev);
    return;
  }
  resolveAlert(eng, `dvrhttp:${dev.id}`);
  st.info = res.info;
  st.last_error = null;

  st.unsupported = {};
  for (const [feature, block] of [["HDD status", res.hdd], ["Camera status", res.cameras],
      ["Recording status", res.recording], ["Temperature", res.temperature]]) {
    if (block && !block.supported) {
      st.unsupported[feature] = block.reason || "not supported";
      const logKey = dev.id + "|" + feature;
      if (!eng.loggedUnsupported.has(logKey)) {
        eng.loggedUnsupported.add(logKey);
        addEvent("info", "system", `${dev.name} (${dev.ip}): ${feature} not available - ${block.reason || "not supported by this device/API"}`, dev.id, dev.name);
      }
    }
  }

  // HDD
  if (res.hdd.supported) {
    st.hdd = { disks: res.hdd.disks, state: hddOverall(res.hdd.disks) };
    for (const d of res.hdd.disks) {
      const k = `hddstat:${dev.id}:${d.id}`;
      if (d.level === "critical") {
        raiseAlert(eng, k, "critical", "hdd", `${dev.name} (${dev.ip}): HDD ${d.name} reports ${d.status}`, dev);
      } else if (d.level === "warning") {
        raiseAlert(eng, k, "warning", "hdd", `${dev.name} (${dev.ip}): HDD ${d.name} status ${d.status} (needs attention)`, dev);
      } else {
        resolveAlert(eng, k, dev, `${dev.name}: HDD ${d.name} is healthy again`);
      }
      const ku = `hdduse:${dev.id}:${d.id}`;
      if (d.used_pct != null) {
        if (d.used_pct >= s.hdd_crit_pct) {
          raiseAlert(eng, ku, "critical", "hdd", `${dev.name} (${dev.ip}): HDD ${d.name} at ${Math.round(d.used_pct)}% full (critical)`, dev);
        } else if (d.used_pct >= s.hdd_warn_pct) {
          raiseAlert(eng, ku, "warning", "hdd", `${dev.name} (${dev.ip}): HDD ${d.name} at ${Math.round(d.used_pct)}% full`, dev);
        } else {
          resolveAlert(eng, ku);
        }
      }
    }
  }

  // cameras
  if (res.cameras.supported) {
    st.cameras = { channels: res.cameras.channels };
    for (const ch of res.cameras.channels) {
      const k = `cam:${dev.id}:${ch.id}`;
      const label = ch.name || `channel ${ch.id}`;
      if (ch.level === "critical") {
        raiseAlert(eng, k, "warning", "camera", `${dev.name} (${dev.ip}): camera ${label} lost connection (${ch.status})`, dev);
      } else {
        resolveAlert(eng, k, dev, `${dev.name}: camera ${label} connection restored`);
      }
    }
  }

  // recording (only alert on a real stop: was recording -> now zero)
  if (res.recording.supported) {
    st.recording = { recording_channels: res.recording.recording_channels, total_channels: res.recording.total_channels };
    const prevRec = eng.lastRecording.get(dev.id);
    const k = `rec:${dev.id}`;
    if (prevRec != null && prevRec > 0 && (res.recording.recording_channels || 0) === 0) {
      raiseAlert(eng, k, "critical", "recording",
        `${dev.name} (${dev.ip}): recording STOPPED unexpectedly (was recording on ${prevRec} channel(s))`, dev);
    } else if ((res.recording.recording_channels || 0) > 0) {
      resolveAlert(eng, k);
    }
    eng.lastRecording.set(dev.id, res.recording.recording_channels);
  }

  if (res.temperature.supported && res.temperature.value_c != null) {
    st.temperature = { value_c: res.temperature.value_c, state: "ok" };
  }
}

function hddOverall(disks) {
  if (disks.some((d) => d.level === "critical")) return "critical";
  if (disks.some((d) => d.level === "warning")) return "warning";
  if (disks.length && disks.every((d) => d.level === "ok")) return "ok";
  return "unknown";
}

// -------------------------------------------------- notifications (n8n)
async function notifyChannels(severity, message) {
  const n = settingsStore.notify;
  const order = { info: 0, warning: 1, critical: 2 };
  if (order[severity] < order[n.min_severity || "info"]) return;
  if (n.n8n_enabled && n.n8n_webhook_url) {
    try {
      const res = await fetch(n.n8n_webhook_url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(n.n8n_token ? { "X-Webhook-Token": n.n8n_token } : {}),
        },
        body: JSON.stringify({
          app: "network-cctv-monitor",
          severity, message, timestamp: new Date().toISOString(),
          summary: engine.summary(),
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) addEvent("warning", "system", `n8n webhook returned HTTP ${res.status}`);
    } catch (e) {
      addEvent("warning", "system", `n8n webhook failed: ${e.message}`);
    }
  }
}

// ------------------------------------------------- device passwords store
// DVR passwords are kept in a separate local file (data/passwords.json),
// never sent back to the browser in plain text.
const devicePasswords = new Map(Object.entries(readJson("passwords.json", {})));
function savePasswords() {
  writeJsonAtomic("passwords.json", Object.fromEntries(devicePasswords));
}

// ================================================================ HTTP
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on("end", () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { resolve(null); }
    });
    req.on("error", () => resolve(null));
  });
}
function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function authUser(req) {
  const payload = verifySession(parseCookies(req).session);
  if (!payload) return null;
  return findUserById(payload.uid) || null;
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

// ---------------------------------------------------------------- router
const routes = [];
function route(method, pattern, handler) {
  // pattern like /api/devices/:id
  const names = [];
  const rx = new RegExp("^" + pattern.replace(/:[^/]+/g, (m) => { names.push(m.slice(1)); return "([^/]+)"; }) + "$");
  routes.push({ method, rx, names, handler });
}

// ------------------------------------------------------------------ auth
route("POST", "/api/login", async (req, res) => {
  const body = await readBody(req);
  const username = (body?.username || "").trim();
  const ip = req.socket.remoteAddress || "unknown";
  const key = username + "|" + ip;
  if (loginBlocked(key)) {
    addEvent("warning", "system", `login temporarily locked for "${username}" (too many failed attempts)`);
    return sendJson(res, 429, { error: "too many failed attempts — try again in 1 minute" });
  }
  const u = findUser(username);
  if (!u || !verifyPassword(body?.password || "", u.salt, u.hash)) {
    loginFail(key);
    addEvent("warning", "system", `failed login attempt for username "${username}"`);
    return sendJson(res, 401, { error: "invalid username or password" });
  }
  loginOk(key);
  res.setHeader("Set-Cookie", createSessionCookie(u));
  logActivity(u, "login", `signed in from ${ip}`);
  sendJson(res, 200, { ok: true, username: u.username, role: u.role });
});
route("POST", "/api/logout", async (req, res) => {
  const user = authUser(req);
  if (user) logActivity(user, "logout", "signed out");
  res.setHeader("Set-Cookie", "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
  sendJson(res, 200, { ok: true });
});
route("GET", "/api/me", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  sendJson(res, 200, {
    username: user.username, role: user.role,
    display_name: user.display_name || user.username,
    prefs: { language: user.prefs?.language || "en", theme: user.prefs?.theme || "system" },
  });
});

// update own profile / preferences (saved automatically)
route("PUT", "/api/me/prefs", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const b = await readBody(req);
  if (!b) return sendJson(res, 400, { error: "invalid JSON" });
  if (b.display_name !== undefined) {
    user.display_name = String(b.display_name).trim().slice(0, 60) || user.username;
  }
  if (!user.prefs) user.prefs = {};
  if (b.language !== undefined && ["en", "fr", "ar"].includes(b.language)) user.prefs.language = b.language;
  if (b.theme !== undefined && ["light", "dark", "system"].includes(b.theme)) user.prefs.theme = b.theme;
  saveUsers();
  logActivity(user, "profile", "updated profile / preferences");
  sendJson(res, 200, { ok: true, display_name: user.display_name, prefs: user.prefs });
});

// change own password (any role)
route("POST", "/api/me/password", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const body = await readBody(req);
  if (!verifyPassword(body?.current || "", user.salt, user.hash)) {
    return sendJson(res, 400, { error: "current password is wrong" });
  }
  if (!body?.new_password || body.new_password.length < 6) {
    return sendJson(res, 400, { error: "new password must be at least 6 characters" });
  }
  const { salt, hash } = hashPassword(body.new_password);
  user.salt = salt; user.hash = hash; user.mustChange = false;
  saveUsers();
  logActivity(user, "password", "changed own password");
  sendJson(res, 200, { ok: true });
});

// ---------------------------------------------------------- users (admin)
route("GET", "/api/users", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  sendJson(res, 200, { users: usersStore.users.map(({ id, username, role, created, mustChange }) => ({ id, username, role, created, mustChange })) });
});
route("POST", "/api/users", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const b = await readBody(req);
  const username = (b?.username || "").trim();
  if (!username || username.length < 2) return sendJson(res, 400, { error: "username required (min 2 chars)" });
  if (findUser(username)) return sendJson(res, 400, { error: "username already exists" });
  if (!b?.password || b.password.length < 6) return sendJson(res, 400, { error: "password must be at least 6 characters" });
  const role = b.role === "admin" ? "admin" : "user";
  const { salt, hash } = hashPassword(b.password);
  const user = { id: randomId(), username, salt, hash, role, created: now(), mustChange: !!b.mustChange };
  usersStore.users.push(user);
  saveUsers();
  addEvent("info", "system", `${admin.username} created user "${username}" (role ${role})`);
  logActivity(admin, "user_create", `created user "${username}" (role ${role})`);
  sendJson(res, 200, { ok: true, user: { id: user.id, username, role, created: user.created } });
});
route("PUT", "/api/users/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const user = findUserById(params.id);
  if (!user) return sendJson(res, 404, { error: "user not found" });
  const b = await readBody(req);
  if (b?.role && ["admin", "user"].includes(b.role)) user.role = b.role;
  if (b?.password) {
    if (b.password.length < 6) return sendJson(res, 400, { error: "password must be at least 6 characters" });
    const { salt, hash } = hashPassword(b.password);
    user.salt = salt; user.hash = hash;
  }
  saveUsers();
  logActivity(admin, "user_update", `updated user "${user.username}" (role ${user.role}${b?.password ? ", password reset" : ""})`);
  sendJson(res, 200, { ok: true });
});
route("DELETE", "/api/users/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const user = findUserById(params.id);
  if (!user) return sendJson(res, 404, { error: "user not found" });
  if (user.role === "admin" && usersStore.users.filter((u) => u.role === "admin").length <= 1) {
    return sendJson(res, 400, { error: "cannot delete the last admin" });
  }
  if (user.id === admin.id) return sendJson(res, 400, { error: "cannot delete yourself" });
  usersStore.users = usersStore.users.filter((u) => u.id !== params.id);
  saveUsers();
  addEvent("info", "system", `user "${user.username}" deleted`);
  logActivity(admin, "user_delete", `deleted user "${user.username}"`);
  sendJson(res, 200, { ok: true });
});

// ----------------------------------------------------------------- status
route("GET", "/api/status", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const devices = devicesStore.map((dev) => {
    const st = engine.state.get(dev.id) || newState(dev);
    return { ...st, stats_24h: deviceStats(dev.id, 24) };
  });
  sendJson(res, 200, {
    now: now(), started: engine.started,
    cred_storage: "local file, passwords never sent to browser",
    summary: engine.summary(), devices,
  });
});

// ---------------------------------------------------------------- devices
route("GET", "/api/devices", async (req, res) => {
  if (!requireAuth(req, res)) return;
  sendJson(res, 200, { devices: devicesStore.map(({ id, name, ip, type, brand, http_port, username, location, client, interval, dvr_interval, check_tcp_ports, snmp_enabled, alert_when_offline }) => ({ id, name, ip, type, brand, http_port, username, location, client, interval, dvr_interval, check_tcp_ports, snmp_enabled, alert_when_offline })) });
});

function normalizeDevice(body, existing = {}) {
  const out = { ...existing };
  const errors = [];
  if ("name" in body) { out.name = String(body.name).trim(); if (!out.name) errors.push("name is required"); }
  if ("ip" in body) { out.ip = String(body.ip).trim(); if (!out.ip) errors.push("ip is required"); }
  if (body.type) {
    if (!["generic", "camera", "dvr", "nvr", "server"].includes(body.type)) errors.push("type must be generic|camera|dvr|nvr|server");
    else out.type = body.type;
  }
  if (body.brand) {
    if (!["auto", "hikvision", "dahua", "onvif"].includes(body.brand)) errors.push("brand must be auto|hikvision|dahua|onvif");
    else out.brand = body.brand;
  }
  for (const f of ["http_port", "interval", "dvr_interval"]) {
    if (body[f] !== undefined && body[f] !== "") {
      const n = parseInt(body[f], 10);
      if (isNaN(n)) errors.push(`${f} must be an integer`); else out[f] = n;
    }
  }
  if (body.check_tcp_ports !== undefined) {
    const raw = Array.isArray(body.check_tcp_ports) ? body.check_tcp_ports
      : String(body.check_tcp_ports).split(",").map((x) => x.trim()).filter(Boolean);
    const ports = raw.map((x) => parseInt(x, 10)).filter((x) => !isNaN(x) && x > 0 && x < 65536);
    out.check_tcp_ports = ports;
  }
  for (const f of ["username", "location", "client"]) {
    if (f in body) out[f] = String(body[f] || "").trim();
  }
  if ("alert_when_offline" in body) out.alert_when_offline = !!body.alert_when_offline;
  return { out, errors };
}

route("POST", "/api/devices", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const body = await readBody(req);
  const { out, errors } = normalizeDevice(body || {});
  if (errors.length) return sendJson(res, 400, { error: errors.join("; ") });
  if (!out.ip) return sendJson(res, 400, { error: "ip is required" });
  out.id = randomId();
  out.created = now();
  out.type = out.type || "generic";
  out.brand = out.brand || "auto";
  devicesStore.push(out);
  saveDevices();
  if (body?.password) { devicePasswords.set(out.id, String(body.password)); savePasswords(); }
  engine.applyConfig();
  addEvent("info", "system", `device added: ${out.name} (${out.ip}) by ${admin.username}`);
  logActivity(admin, "device_create", `added device "${out.name}" (${out.ip})`);
  sendJson(res, 200, { device: publicDevice(out) });
});

route("PUT", "/api/devices/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const dev = devicesStore.find((d) => d.id === params.id);
  if (!dev) return sendJson(res, 404, { error: "device not found" });
  const body = await readBody(req);
  const { out, errors } = normalizeDevice(body || {}, dev);
  if (errors.length) return sendJson(res, 400, { error: errors.join("; ") });
  Object.assign(dev, out);
  saveDevices();
  if ("password" in (body || {})) {
    if (body.password) { devicePasswords.set(dev.id, String(body.password)); savePasswords(); }
    else { devicePasswords.delete(dev.id); savePasswords(); }
  }
  engine.applyConfig();
  engine.requestCheck(dev.id);
  logActivity(admin, "device_update", `modified device "${dev.name}" (${dev.ip})`);
  sendJson(res, 200, { device: publicDevice(dev) });
});

route("DELETE", "/api/devices/:id", async (req, res, params) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const i = devicesStore.findIndex((d) => d.id === params.id);
  if (i < 0) return sendJson(res, 404, { error: "device not found" });
  const dev = devicesStore[i];
  devicesStore.splice(i, 1);
  saveDevices();
  devicePasswords.delete(params.id); savePasswords();
  engine.applyConfig();
  addEvent("info", "system", `device removed: ${dev.name} (${dev.ip}) by ${admin.username}`);
  logActivity(admin, "device_delete", `removed device "${dev.name}" (${dev.ip})`);
  sendJson(res, 200, { ok: true });
});

route("POST", "/api/devices/:id/check", async (req, res, params) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  sendJson(res, 200, { ok: engine.requestCheck(params.id) });
});

// immediate check on every device (dashboard quick action)
route("POST", "/api/devices/check-all", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  let n = 0;
  for (const d of devicesStore) { if (engine.requestCheck(d.id)) n++; }
  logActivity(admin, "check_all", `requested immediate check on ${n} device(s)`);
  sendJson(res, 200, { ok: true, checked: n });
});

route("GET", "/api/device/:id/history", async (req, res, params) => {
  if (!requireAuth(req, res)) return;
  const hours = Math.min(720, parseInt(new URL(req.url, "http://x").searchParams.get("hours") || "24", 10));
  const since = now() - hours * 3600 * 1000;
  const series = samples.filter((s) => s.device_id === params.id && s.ts >= since)
    .slice(-200).map((s) => ({ t: s.ts, ms: s.latency_ms }));
  sendJson(res, 200, { stats: deviceStats(params.id, hours), series });
});

// -------------------------------------------------------------- discovery
route("POST", "/api/discover", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const body = (await readBody(req)) || {};
  sendJson(res, 200, discovery.start(body.cidr));
});
route("GET", "/api/discover", async (req, res) => {
  if (!requireAuth(req, res)) return;
  sendJson(res, 200, discovery.status());
});

// ----------------------------------------------------------------- events
route("GET", "/api/events", async (req, res) => {
  if (!requireAuth(req, res)) return;
  const q = new URL(req.url, "http://x").searchParams;
  let list = [...events].reverse();
  if (q.get("severity")) list = list.filter((e) => e.severity === q.get("severity"));
  if (q.get("category")) list = list.filter((e) => e.category === q.get("category"));
  if (q.get("search")) { const s = q.get("search").toLowerCase(); list = list.filter((e) => (e.message || "").toLowerCase().includes(s)); }
  sendJson(res, 200, { events: list.slice(0, Math.min(1000, parseInt(q.get("limit") || "200", 10))) });
});
route("GET", "/api/events.csv", async (req, res) => {
  if (!requireAuth(req, res)) return;
  const hours = parseInt(new URL(req.url, "http://x").searchParams.get("hours") || "168", 10);
  const since = now() - hours * 3600 * 1000;
  const rows = events.filter((e) => e.ts >= since);
  const lines = ["timestamp,device_id,device_name,severity,category,message"];
  for (const r of rows) {
    const ts = new Date(r.ts).toISOString();
    lines.push(`"${ts}","${r.device_id || ""}","${r.device_name || ""}","${r.severity}","${r.category}","${(r.message || "").replace(/"/g, "'").replace(/\n/g, " ")}"`);
  }
  res.writeHead(200, { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": "attachment; filename=monitor_events.csv" });
  res.end(lines.join("\n"));
});
route("POST", "/api/events/clear", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  events = [];
  writeJsonAtomic("events.json", events);
  addEvent("info", "system", "event history cleared by user");
  logActivity(admin, "events_clear", "cleared event history");
  sendJson(res, 200, { ok: true });
});

// --------------------------------------------------------------- settings
route("GET", "/api/settings", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  sendJson(res, 200, { settings: settingsStore, integration_api_key: INTEGRATION_API_KEY });
});
route("POST", "/api/settings", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const b = await readBody(req);
  if (!b) return sendJson(res, 400, { error: "invalid JSON" });
  for (const k of ["interval_default", "dvr_interval_default", "offline_fail_threshold", "online_ok_threshold",
      "hdd_warn_pct", "hdd_crit_pct", "renotify_minutes", "sample_retention_days"]) {
    if (b[k] !== undefined && !isNaN(parseInt(b[k], 10))) settingsStore[k] = parseInt(b[k], 10);
  }
  if (b.notify) {
    const n = settingsStore.notify;
    for (const k of ["n8n_enabled", "n8n_webhook_url", "n8n_token", "min_severity"]) {
      if (b.notify[k] !== undefined) n[k] = b.notify[k];
    }
  }
  saveSettings();
  logActivity(admin, "settings", "updated monitoring / notification settings");
  sendJson(res, 200, { ok: true, settings: settingsStore });
});
route("POST", "/api/test-notification", async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const n = settingsStore.notify;
  const results = {};
  if (n.n8n_enabled && n.n8n_webhook_url) {
    try {
      const r = await fetch(n.n8n_webhook_url, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(n.n8n_token ? { "X-Webhook-Token": n.n8n_token } : {}) },
        body: JSON.stringify({ app: "network-cctv-monitor", severity: "info", message: "Test notification from Network & CCTV Monitor", timestamp: new Date().toISOString() }),
        signal: AbortSignal.timeout(10000),
      });
      results.n8n = r.ok ? "sent" : `failed: HTTP ${r.status}`;
    } catch (e) { results.n8n = "failed: " + e.message; }
  } else results.info = "n8n webhook is not configured/enabled";
  sendJson(res, 200, results);
});

// ------------------------------------------------------------ activity log
route("GET", "/api/activity", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const q = new URL(req.url, "http://x").searchParams;
  const limit = Math.min(500, parseInt(q.get("limit") || "100", 10));
  const search = (q.get("search") || "").toLowerCase();
  const action = q.get("action") || "";
  let list = [...activityLog].reverse();
  if (action) list = list.filter((a) => a.action === action);
  if (search) list = list.filter((a) =>
    (a.username + " " + a.action + " " + a.detail).toLowerCase().includes(search));
  sendJson(res, 200, { activity: list.slice(0, limit) });
});
route("GET", "/api/activity/actions", async (req, res) => {
  if (!requireAuth(req, res)) return;
  const set = [...new Set(activityLog.map((a) => a.action))].sort();
  sendJson(res, 200, { actions: set });
});

// ------------------------------------------------- notification center
route("GET", "/api/notifications", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const seenTs = user.notif_seen_ts || 0;
  const list = [...events].reverse().slice(0, 100);
  const unread = events.filter((e) => e.ts > seenTs && (e.severity === "warning" || e.severity === "critical")).length;
  sendJson(res, 200, { notifications: list, unread, seen_ts: seenTs });
});
route("POST", "/api/notifications/seen", async (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  user.notif_seen_ts = now();
  saveUsers();
  sendJson(res, 200, { ok: true });
});

// ------------------------------------------------- backup & restore (admin)
route("GET", "/api/admin/backup", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const payload = {
    app: "network-cctv-monitor", format_version: 1,
    exported_at: new Date().toISOString(),
    settings: settingsStore,
    devices: devicesStore,
    users: usersStore.users,
    events, samples, activity: activityLog,
    device_passwords: Object.fromEntries(devicePasswords),
  };
  logActivity(admin, "backup", "downloaded full data backup");
  const body = JSON.stringify(payload, null, 2);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  res.writeHead(200, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Disposition": `attachment; filename="nmc-backup-${stamp}.json"`,
    "Cache-Control": "no-store",
  });
  res.end(body);
});
route("POST", "/api/admin/restore", async (req, res) => {
  const admin = requireAdmin(req, res);
  if (!admin) return;
  const b = await readBody(req);
  if (!b || b.app !== "network-cctv-monitor" || !Array.isArray(b.devices) || !Array.isArray(b.users)) {
    return sendJson(res, 400, { error: "invalid backup file (expected a Network & CCTV Monitor backup JSON)" });
  }
  const s = b.settings || {};
  for (const k of ["interval_default", "dvr_interval_default", "offline_fail_threshold", "online_ok_threshold",
      "hdd_warn_pct", "hdd_crit_pct", "renotify_minutes", "sample_retention_days"]) {
    if (s[k] !== undefined && !isNaN(parseInt(s[k], 10))) settingsStore[k] = parseInt(s[k], 10);
  }
  if (s.notify) settingsStore.notify = { ...settingsStore.notify, ...s.notify };
  devicesStore.length = 0;
  for (const d of b.devices) devicesStore.push(d);
  usersStore.users = b.users.map((u) => ({
    ...u, prefs: u.prefs || {}, notif_seen_ts: u.notif_seen_ts || 0,
  }));
  events = Array.isArray(b.events) ? b.events : [];
  samples = Array.isArray(b.samples) ? b.samples : [];
  activityLog = Array.isArray(b.activity) ? b.activity : activityLog;
  devicePasswords.clear();
  for (const [k, v] of Object.entries(b.device_passwords || {})) devicePasswords.set(k, String(v));
  saveSettings();
  saveUsers();
  savePasswords();
  writeJsonAtomic("events.json", events);
  writeJsonAtomic("samples.json", samples);
  writeJsonAtomic("activity.json", activityLog);
  engine.applyConfig();
  logActivity(admin, "restore", `restored backup from ${b.exported_at || "unknown date"} (${devicesStore.length} devices, ${usersStore.users.length} users)`);
  addEvent("info", "system", `backup restored by ${admin.username}`);
  sendJson(res, 200, { ok: true, devices: devicesStore.length, users: usersStore.users.length });
});

// ---------------------------------------------- external API (API key)
// For n8n workflows and LibreChat Actions / custom tools.
function checkApiKey(req) {
  const k = req.headers["x-api-key"] || (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!k || k !== INTEGRATION_API_KEY) return false;
  return true;
}
function externalGuard(req, res) {
  if (!checkApiKey(req)) { sendJson(res, 401, { error: "invalid or missing API key (X-API-Key header)" }); return false; }
  return true;
}

route("GET", "/api/external/status", async (req, res) => {
  if (!externalGuard(req, res)) return;
  const devices = devicesStore.map((dev) => {
    const st = engine.state.get(dev.id) || {};
    return { id: dev.id, name: dev.name, ip: dev.ip, type: dev.type, status: st.status || "pending",
      latency_ms: st.latency_ms ?? null, loss_pct: st.loss_pct ?? null, location: dev.location || "",
      hdd: st.hdd ? st.hdd.state : null, temperature: st.temperature?.value_c ?? null };
  });
  sendJson(res, 200, { now: new Date().toISOString(), summary: engine.summary(), devices });
});
route("GET", "/api/external/events", async (req, res) => {
  if (!externalGuard(req, res)) return;
  const limit = Math.min(100, parseInt(new URL(req.url, "http://x").searchParams.get("limit") || "20", 10));
  const sev = new URL(req.url, "http://x").searchParams.get("severity");
  let list = [...events].reverse();
  if (sev) list = list.filter((e) => e.severity === sev);
  sendJson(res, 200, { events: list.slice(0, limit) });
});
route("GET", "/api/external/openapi.json", async (req, res) => {
  sendJson(res, 200, {
    openapi: "3.0.3",
    info: { title: "Network & CCTV Monitor API", description: "Real monitoring data: device status, alerts and events. Use for n8n workflows and LibreChat Actions.", version: "2.0.0" },
    servers: [{ url: "/" }],
    components: { securitySchemes: { ApiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" } } },
    security: [{ ApiKeyAuth: [] }],
    paths: {
      "/api/external/status": {
        get: {
          operationId: "getMonitoringStatus",
          summary: "Get current status of all monitored network devices, DVRs and NVRs (online/offline, latency, HDD health, active alerts)",
          responses: { "200": { description: "Current monitoring summary", content: { "application/json": { schema: { type: "object" } } } }, "401": { description: "Invalid API key" } },
        },
      },
      "/api/external/events": {
        get: {
          operationId: "getRecentEvents",
          summary: "Get recent alert events (offline, HDD errors, camera loss, recording stopped...). Optional query: limit (1-100), severity (info|warning|critical)",
          parameters: [
            { name: "limit", in: "query", schema: { type: "integer", default: 20 } },
            { name: "severity", in: "query", schema: { type: "string", enum: ["info", "warning", "critical"] } },
          ],
          responses: { "200": { description: "Recent events", content: { "application/json": { schema: { type: "object" } } } }, "401": { description: "Invalid API key" } },
        },
      },
    },
  });
});

// ------------------------------------------------------------ static UI
route("GET", "/", async (req, res) => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"));
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(html);
});
route("GET", "/healthz", async (req, res) => sendJson(res, 200, { ok: true, uptime_s: Math.round((now() - engine.started) / 1000) }));

function publicDevice(d) {
  const { id, name, ip, type, brand, http_port, username, location, client, interval, dvr_interval, check_tcp_ports, alert_when_offline } = d;
  return { id, name, ip, type, brand, http_port, username, location, client, interval, dvr_interval, check_tcp_ports, alert_when_offline };
}

// ------------------------------------------------------------ main server
const server = http.createServer(async (req, res) => {
  try {
    const urlPath = decodeURIComponent(new URL(req.url, "http://x").pathname);
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = urlPath.match(r.rx);
      if (m) {
        const params = {};
        r.names.forEach((n, i) => (params[n] = m[i + 1]));
        await r.handler(req, res, params);
        return;
      }
    }
    sendJson(res, 404, { error: "not found" });
  } catch (e) {
    console.error("request error:", e);
    if (!res.headersSent) sendJson(res, 500, { error: "internal error: " + e.message });
  }
});

engine.start();
server.listen(PORT, HOST, () => {
  console.log("=".repeat(60));
  console.log("Network & CCTV Monitor (Node/Docker edition)");
  console.log(`Dashboard:  http://localhost:${PORT}`);
  console.log(`External API key (for n8n / LibreChat): ${INTEGRATION_API_KEY}`);
  console.log(`Admin user: ${ADMIN_USERNAME} (set via ADMIN_PASSWORD at first start)`);
  console.log("=".repeat(60));
});

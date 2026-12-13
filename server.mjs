// Portail n8n + LibreChat : authentification admin/user, proxy sécurisé vers n8n, supervision.
import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const env = (k, d = '') => (process.env[k] ?? d).trim();
const noSlash = (s) => s.replace(/\/+$/, '');

const PORT = Number(env('PORT', '3000'));
const JWT_SECRET = env('JWT_SECRET');
const SESSION_HOURS = Number(env('SESSION_HOURS', '12'));
const COOKIE_SECURE = env('COOKIE_SECURE', 'true') === 'true';
const DATA_DIR = env('DATA_DIR', '/data');

const N8N_BASE_URL = noSlash(env('N8N_BASE_URL'));
const N8N_WEBHOOK_URL = env('N8N_WEBHOOK_URL');
const N8N_WEBHOOK_SECRET = env('N8N_WEBHOOK_SECRET');
const N8N_API_KEY = env('N8N_API_KEY');
const N8N_TIMEOUT_MS = Number(env('N8N_TIMEOUT_MS', '120000'));

const LIBRECHAT_URL = noSlash(env('LIBRECHAT_URL'));
const LIBRECHAT_API_URL = noSlash(env('LIBRECHAT_API_URL', LIBRECHAT_URL));

if (JWT_SECRET.length < 32) {
  console.error('JWT_SECRET manquant ou trop court (minimum 32 caractères).');
  process.exit(1);
}

// ---------- Utilisateurs (fichier JSON dans le volume /data) ----------
const USERS_FILE = path.join(DATA_DIR, 'users.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
let users = [];
try { users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { users = []; }
const saveUsers = () => {
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(users, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, USERS_FILE);
};

// Comptes de départ pilotés par les variables d'environnement (synchronisés à chaque démarrage)
function seed(role, userKey, passKey) {
  const username = env(userKey), password = env(passKey);
  if (!username || !password) return;
  const hash = bcrypt.hashSync(password, 12);
  const u = users.find((x) => x.username === username);
  if (u) Object.assign(u, { hash, role, seeded: true });
  else users.push({ username, hash, role, seeded: true, createdAt: new Date().toISOString() });
}
seed('admin', 'ADMIN_USERNAME', 'ADMIN_PASSWORD');
seed('user', 'USER_USERNAME', 'USER_PASSWORD');
saveUsers();
if (!users.some((u) => u.role === 'admin')) {
  console.error('Aucun admin : définissez ADMIN_USERNAME et ADMIN_PASSWORD.');
  process.exit(1);
}
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(8).toString('hex'), 12);

// ---------- App ----------
const app = express();
app.set('trust proxy', 1); // Coolify / Traefik
app.disable('x-powered-by');
app.use(express.json({ limit: '256kb' }));

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
  });
  next();
});

// Anti-CSRF simple : toute requête qui modifie l'état doit porter cet en-tête personnalisé
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && req.get('x-requested-with') !== 'portail')
    return res.status(403).json({ error: 'Requête refusée' });
  next();
});

const cookieOf = (req, name) =>
  (req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).find(([k]) => k === name)?.[1];

function auth(role) {
  return (req, res, next) => {
    try {
      const p = jwt.verify(cookieOf(req, 'portail_session') || '', JWT_SECRET);
      const u = users.find((x) => x.username === p.sub);
      if (!u) throw new Error('inconnu');
      req.user = { username: u.username, role: u.role };
      if (role && u.role !== role) return res.status(403).json({ error: 'Réservé aux administrateurs' });
      next();
    } catch {
      res.status(401).json({ error: 'Non connecté' });
    }
  };
}

// Limitation des tentatives de connexion (en mémoire)
const attempts = new Map();
const tooMany = (ip) => {
  const a = attempts.get(ip);
  return a && a.count >= 8 && Date.now() < a.until;
};
const fail = (ip) => {
  const a = attempts.get(ip) || { count: 0, until: 0 };
  a.count += 1; a.until = Date.now() + 15 * 60 * 1000; attempts.set(ip, a);
};

app.get('/health', (_req, res) => res.json({ ok: true }));
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.post('/api/login', (req, res) => {
  const ip = req.ip;
  if (tooMany(ip)) return res.status(429).json({ error: 'Trop de tentatives, réessayez dans 15 minutes' });
  const { username = '', password = '' } = req.body || {};
  const u = users.find((x) => x.username === username);
  const ok = bcrypt.compareSync(String(password), u ? u.hash : DUMMY_HASH) && !!u;
  if (!ok) { fail(ip); return res.status(401).json({ error: 'Identifiants invalides' }); }
  attempts.delete(ip);
  const token = jwt.sign({ sub: u.username, role: u.role }, JWT_SECRET, { expiresIn: `${SESSION_HOURS}h` });
  res.cookie('portail_session', token, {
    httpOnly: true, sameSite: 'lax', secure: COOKIE_SECURE, maxAge: SESSION_HOURS * 3600 * 1000, path: '/',
  });
  res.json({ username: u.username, role: u.role });
});

app.post('/api/logout', (_req, res) => { res.clearCookie('portail_session', { path: '/' }); res.json({ ok: true }); });

app.get('/api/me', auth(), (req, res) =>
  res.json({ ...req.user, librechatUrl: LIBRECHAT_URL, chatEnabled: !!N8N_WEBHOOK_URL }));

// ---------- Proxy vers le webhook n8n ----------
app.post('/api/chat', auth(), async (req, res) => {
  if (!N8N_WEBHOOK_URL) return res.status(503).json({ error: 'N8N_WEBHOOK_URL non configuré' });
  const message = String(req.body?.message || '').slice(0, 8000);
  if (!message.trim()) return res.status(400).json({ error: 'Message vide' });
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), N8N_TIMEOUT_MS);
  try {
    const r = await fetch(N8N_WEBHOOK_URL, {
      method: 'POST',
      signal: ctl.signal,
      headers: { 'Content-Type': 'application/json', ...(N8N_WEBHOOK_SECRET && { 'X-Webhook-Secret': N8N_WEBHOOK_SECRET }) },
      body: JSON.stringify({
        message,
        sessionId: `${req.user.username}:${String(req.body?.sessionId || 'default').slice(0, 64)}`,
        user: req.user,
      }),
    });
    const text = await r.text();
    if (!r.ok) return res.status(502).json({ error: `n8n a répondu ${r.status}` });
    let reply = text;
    try {
      const j = JSON.parse(text);
      const o = Array.isArray(j) ? j[0] : j;
      reply = o?.output ?? o?.reply ?? o?.text ?? o?.message ?? JSON.stringify(o);
    } catch { /* réponse texte brut */ }
    res.json({ reply });
  } catch (e) {
    res.status(504).json({ error: e.name === 'AbortError' ? 'Délai dépassé côté n8n' : 'n8n injoignable' });
  } finally { clearTimeout(timer); }
});

// ---------- Administration ----------
const probe = async (url, headers = {}) => {
  if (!url) return { configured: false };
  try {
    const r = await fetch(url, { headers, signal: AbortSignal.timeout(6000) });
    return { configured: true, ok: r.ok, status: r.status, body: r.ok ? await r.json().catch(() => null) : null };
  } catch (e) { return { configured: true, ok: false, error: e.message }; }
};

app.get('/api/status', auth('admin'), async (_req, res) => {
  const [n8n, wf, lc] = await Promise.all([
    probe(N8N_BASE_URL && `${N8N_BASE_URL}/healthz`),
    N8N_API_KEY ? probe(`${N8N_BASE_URL}/api/v1/workflows?limit=100`, { 'X-N8N-API-KEY': N8N_API_KEY }) : { configured: false },
    probe(LIBRECHAT_API_URL && `${LIBRECHAT_API_URL}/health`),
  ]);
  res.json({
    n8n: { ok: n8n.ok ?? false, configured: n8n.configured, detail: n8n.error || (n8n.status && `HTTP ${n8n.status}`) },
    workflows: wf.ok ? (wf.body?.data || []).map((w) => ({ name: w.name, active: w.active })) : null,
    workflowsError: wf.configured && !wf.ok ? wf.error || `HTTP ${wf.status}` : null,
    librechat: { ok: lc.ok ?? false, configured: lc.configured, detail: lc.error || (lc.status && `HTTP ${lc.status}`) },
  });
});

const validUser = (u) => /^[a-zA-Z0-9._-]{3,32}$/.test(u || '');
const publicUser = (u) => ({ username: u.username, role: u.role, seeded: !!u.seeded, createdAt: u.createdAt });

app.get('/api/users', auth('admin'), (_req, res) => res.json(users.map(publicUser)));

app.post('/api/users', auth('admin'), async (req, res) => {
  const { username, password, role = 'user', librechat = false, email = '' } = req.body || {};
  if (!validUser(username)) return res.status(400).json({ error: 'Identifiant invalide (3-32 caractères : lettres, chiffres . _ -)' });
  if (String(password || '').length < 10) return res.status(400).json({ error: 'Mot de passe : 10 caractères minimum' });
  if (!['admin', 'user'].includes(role)) return res.status(400).json({ error: 'Rôle invalide' });
  if (users.some((u) => u.username === username)) return res.status(409).json({ error: 'Identifiant déjà utilisé' });
  users.push({ username, hash: bcrypt.hashSync(password, 12), role, createdAt: new Date().toISOString() });
  saveUsers();
  let librechatResult = null;
  if (librechat) {
    // Nécessite ALLOW_REGISTRATION=true côté LibreChat
    try {
      const r = await fetch(`${LIBRECHAT_API_URL}/api/auth/register`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ name: username, username, email: email || `${username}@local.invalid`, password, confirm_password: password }),
      });
      librechatResult = r.ok ? 'créé' : `refusé (HTTP ${r.status})`;
    } catch (e) { librechatResult = `erreur : ${e.message}`; }
  }
  res.status(201).json({ ok: true, librechat: librechatResult });
});

app.post('/api/users/:username/password', auth('admin'), (req, res) => {
  const u = users.find((x) => x.username === req.params.username);
  if (!u) return res.status(404).json({ error: 'Introuvable' });
  if (u.seeded) return res.status(400).json({ error: 'Compte piloté par les variables d\'environnement' });
  if (String(req.body?.password || '').length < 10) return res.status(400).json({ error: 'Mot de passe : 10 caractères minimum' });
  u.hash = bcrypt.hashSync(req.body.password, 12); saveUsers(); res.json({ ok: true });
});

app.delete('/api/users/:username', auth('admin'), (req, res) => {
  const u = users.find((x) => x.username === req.params.username);
  if (!u) return res.status(404).json({ error: 'Introuvable' });
  if (u.seeded) return res.status(400).json({ error: 'Compte piloté par les variables d\'environnement' });
  users = users.filter((x) => x !== u); saveUsers(); res.json({ ok: true });
});

app.listen(PORT, '0.0.0.0', () => console.log(`Portail démarré sur :${PORT}`));

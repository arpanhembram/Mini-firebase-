/**
 * Mini Firebase for AI
 * --------------------
 * One Express server, two JSON files for storage (db.json + rules.json).
 * Run:     npm install && npm start
 * Tunnel:  cloudflared tunnel --url http://localhost:3000
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || 'admin123';

const DB_FILE = path.join(__dirname, 'db.json');
const RULES_FILE = path.join(__dirname, 'rules.json');

const DEFAULT_RULES = {
  shops: { read: true, write: true },
  notes: { read: true, write: true },
};

/* ------------------------------------------------------------------ */
/* Storage helpers                                                     */
/* ------------------------------------------------------------------ */

// Write atomically: write temp file, then rename over the real one.
function writeJson(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
}

// Load a JSON file. If it does not exist, create it with `fallback`.
// If it exists but is broken, stop instead of overwriting the user's data.
function loadOrCreate(file, fallback) {
  if (!fs.existsSync(file)) {
    writeJson(file, fallback);
    return JSON.parse(JSON.stringify(fallback));
  }
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error('Cannot parse ' + file + ': ' + e.message);
    console.error('Fix or delete the file, then start again.');
    process.exit(1);
  }
}

const db = loadOrCreate(DB_FILE, { keys: [], collections: {}, rules: {} });
if (!Array.isArray(db.keys)) db.keys = [];
if (!db.collections || typeof db.collections !== 'object') db.collections = {};
if (!db.rules || typeof db.rules !== 'object') db.rules = {};

let rules = loadOrCreate(RULES_FILE, DEFAULT_RULES);

const saveDb = () => writeJson(DB_FILE, db);
const saveRules = () => writeJson(RULES_FILE, rules);

/* ------------------------------------------------------------------ */
/* Small utilities                                                     */
/* ------------------------------------------------------------------ */

const has = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);

// Constant-time string compare (keys are secrets).
function safeEq(a, b) {
  const A = Buffer.from(String(a || ''));
  const B = Buffer.from(String(b || ''));
  return A.length === B.length && crypto.timingSafeEqual(A, B);
}

const randomId = () => crypto.randomBytes(8).toString('hex');

// In-memory log of the last 50 API calls (shown on the dashboard).
const logs = [];

/* ------------------------------------------------------------------ */
/* App + CORS                                                          */
/* ------------------------------------------------------------------ */

const app = express();

// CORS: allow everything, so any browser-based AI can call us.
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'X-Api-Key, X-Admin-Key, Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, PUT, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: '1mb' }));

// Request logger (skips dashboard polling and hides full keys in URLs).
app.use((req, res, next) => {
  res.on('finish', () => {
    const p = req.originalUrl.split('?')[0];
    if (!p.startsWith('/api/')) return;
    if (['/api/logs', '/api/stats', '/api/health'].includes(p)) return;
    logs.unshift({
      time: new Date().toISOString(),
      method: req.method,
      path: p.startsWith('/api/keys/') ? '/api/keys/***' : p,
      status: res.statusCode,
      who: req.who || '-',
    });
    if (logs.length > 50) logs.length = 50;
  });
  next();
});

/* ------------------------------------------------------------------ */
/* Auth middleware                                                     */
/* ------------------------------------------------------------------ */

// Admin only (X-Admin-Key).
function requireAdmin(req, res, next) {
  if (!safeEq(req.get('X-Admin-Key'), ADMIN_KEY)) {
    return res.status(401).json({ error: 'invalid admin key' });
  }
  req.isAdmin = true;
  req.who = 'admin';
  next();
}

// Data APIs: a valid X-Api-Key, or the admin key (admin bypasses rules).
function requireApiKey(req, res, next) {
  const adminHeader = req.get('X-Admin-Key');
  if (adminHeader && safeEq(adminHeader, ADMIN_KEY)) {
    req.isAdmin = true;
    req.who = 'admin';
    return next();
  }
  const given = req.get('X-Api-Key');
  const found = given && db.keys.find((k) => safeEq(k.key, given));
  if (!found) return res.status(401).json({ error: 'invalid api key' });
  req.who = found.name;
  next();
}

// Collection names: letters, digits, _ and - only (blocks __proto__ tricks).
const BAD_NAMES = new Set(['__proto__', 'constructor', 'prototype']);
function validateCollection(req, res, next) {
  const c = req.params.collection;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(c) || BAD_NAMES.has(c)) {
    return res.status(400).json({ error: 'invalid collection name' });
  }
  next();
}

// Rules: GET needs read != false, POST/PUT/DELETE need write != false.
// Collections that are not in rules are open. Admin always bypasses.
function checkRules(req, res, next) {
  if (req.isAdmin) return next();
  const rule = has(rules, req.params.collection) ? rules[req.params.collection] : null;
  const isRead = req.method === 'GET';
  const allowed = !rule || (isRead ? rule.read !== false : rule.write !== false);
  if (!allowed) return res.status(403).json({ error: 'blocked by rules' });
  next();
}

const dataGuard = [requireApiKey, validateCollection, checkRules];

// POST/PUT bodies must be a non-empty JSON object.
function needBody(req, res) {
  const b = req.body;
  if (!b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).length === 0) {
    res.status(400).json({ error: 'send a JSON object body with Content-Type: application/json' });
    return false;
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Public routes                                                       */
/* ------------------------------------------------------------------ */

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'), (err) => {
    if (err) res.status(404).send('index.html not found next to server.js');
  });
});

app.get('/api/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

/* ------------------------------------------------------------------ */
/* Admin: keys, rules, stats, logs                                     */
/* ------------------------------------------------------------------ */

// Create API key
app.post('/api/keys', requireAdmin, (req, res) => {
  const name = req.body && typeof req.body.name === 'string' ? req.body.name.trim() : '';
  if (!name || name.length > 60) {
    return res.status(400).json({ error: 'name is required (max 60 characters)' });
  }
  const key = crypto.randomBytes(16).toString('hex');
  db.keys.push({ key, name, createdAt: new Date().toISOString() });
  saveDb();
  res.json({ key, name });
});

// List keys (only first 6 characters are shown)
app.get('/api/keys', requireAdmin, (req, res) => {
  res.json(db.keys.map((k) => ({ name: k.name, key: k.key.slice(0, 6) + '...', createdAt: k.createdAt })));
});

// Delete key. Accepts the full key, or the 6-char prefix shown in the list.
app.delete('/api/keys/:key', requireAdmin, (req, res) => {
  const p = req.params.key;
  let matches = db.keys.filter((k) => k.key === p);
  if (matches.length === 0 && p.length >= 6) matches = db.keys.filter((k) => k.key.startsWith(p));
  if (matches.length === 0) return res.status(404).json({ error: 'key not found' });
  if (matches.length > 1) return res.status(400).json({ error: 'prefix matches more than one key' });
  db.keys = db.keys.filter((k) => k !== matches[0]);
  saveDb();
  res.json({ ok: true });
});

// Rules
app.get('/api/rules', requireAdmin, (req, res) => res.json(rules));

app.post('/api/rules', requireAdmin, (req, res) => {
  const b = req.body;
  const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
  if (!isObj(b) || !Object.values(b).every(isObj)) {
    return res.status(400).json({ error: 'rules must look like { "collection": { "read": true, "write": true } }' });
  }
  rules = b;
  saveRules();
  res.json(rules);
});

// Dashboard numbers
app.get('/api/stats', requireAdmin, (req, res) => {
  const names = Object.keys(db.collections);
  const records = names.reduce((n, c) => n + Object.keys(db.collections[c]).length, 0);
  res.json({ collections: names.length, records, keys: db.keys.length });
});

// Dashboard live log
app.get('/api/logs', requireAdmin, (req, res) => res.json(logs));

/* ------------------------------------------------------------------ */
/* Data APIs                                                           */
/* ------------------------------------------------------------------ */

// Save one record
app.post('/api/records/:collection', dataGuard, (req, res) => {
  if (!needBody(req, res)) return;
  const c = req.params.collection;
  if (!has(db.collections, c)) db.collections[c] = {};
  const id = randomId();
  const record = { ...req.body, id, _createdAt: new Date().toISOString() };
  db.collections[c][id] = record;
  saveDb();
  res.json(record);
});

// Read all in collection
app.get('/api/records/:collection', dataGuard, (req, res) => {
  const col = has(db.collections, req.params.collection) ? db.collections[req.params.collection] : {};
  res.json(Object.values(col));
});

// Read one
app.get('/api/records/:collection/:id', dataGuard, (req, res) => {
  const col = has(db.collections, req.params.collection) ? db.collections[req.params.collection] : {};
  if (!has(col, req.params.id)) return res.status(404).json({ error: 'record not found' });
  res.json(col[req.params.id]);
});

// Update one (merges fields; id and _createdAt are kept)
app.put('/api/records/:collection/:id', dataGuard, (req, res) => {
  if (!needBody(req, res)) return;
  const col = has(db.collections, req.params.collection) ? db.collections[req.params.collection] : {};
  const id = req.params.id;
  if (!has(col, id)) return res.status(404).json({ error: 'record not found' });
  col[id] = { ...col[id], ...req.body, id, _createdAt: col[id]._createdAt, _updatedAt: new Date().toISOString() };
  saveDb();
  res.json(col[id]);
});

// Delete one
app.delete('/api/records/:collection/:id', dataGuard, (req, res) => {
  const col = has(db.collections, req.params.collection) ? db.collections[req.params.collection] : {};
  if (!has(col, req.params.id)) return res.status(404).json({ error: 'record not found' });
  delete col[req.params.id];
  saveDb();
  res.json({ ok: true, deleted: req.params.id });
});

/* ------------------------------------------------------------------ */
/* Fallbacks                                                           */
/* ------------------------------------------------------------------ */

app.use('/api', (req, res) => res.status(404).json({ error: 'not found' }));

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid JSON body' });
  console.error(err);
  res.status(500).json({ error: 'server error' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('Mini Firebase running on http://0.0.0.0:' + PORT);
  if (!process.env.ADMIN_KEY) console.log('Using default ADMIN_KEY "admin123". Set ADMIN_KEY before sharing the tunnel.');
});

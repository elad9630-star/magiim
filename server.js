const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Pool } = require('pg');
const compression = require('compression');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-insecure-secret-change-me';
if (process.env.RENDER && !process.env.SESSION_SECRET) {
  console.error('SESSION_SECRET is not set - refusing to start (owner logins could be forged).');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && process.env.DATABASE_URL.includes('render.com')
    ? { rejectUnauthorized: false }
    : false
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS event_state (
      slug TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS event_owners (
      slug TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
}

// Removed: temporary Basic-Auth preview gate. Real per-customer login (signup/login
// below) now protects each owner's private dashboard, so this stopgap is no longer
// needed - and it was blocking browsers from loading the site at all.

app.use(compression());
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  });
  next();
});
// Big bodies only where the owner saves the event or someone uploads a photo.
const bigJson = express.json({ limit: '15mb' });
const smallJson = express.json({ limit: '100kb' });
app.use((req, res, next) => {
  const big = (req.method === 'PUT' && req.path.startsWith('/api/state/')) || req.path.startsWith('/api/photos/');
  return (big ? bigJson : smallJson)(req, res, next);
});

// Simple in-memory rate limiter: at most `max` hits per `windowMs` per key.
const rateBuckets = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  let rec = rateBuckets.get(key);
  if (!rec || now - rec.first > windowMs) { rec = { first: now, count: 0 }; rateBuckets.set(key, rec); }
  rec.count++;
  if (rateBuckets.size > 20000) {
    for (const [k, v] of rateBuckets) if (now - v.first > 60 * 60 * 1000) rateBuckets.delete(k);
  }
  return rec.count > max;
}

// --- minimal cookie parsing (no extra dependency) ---
function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  raw.split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i === -1) return;
    out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

// --- signed session token: base64url(json).hmac ---
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${mac}`;
}
function verify(token) {
  if (!token) return null;
  const [body, mac] = token.split('.');
  if (!body || !mac) return null;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const a = Buffer.from(mac), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}
function setSessionCookie(req, res, slug) {
  const token = sign({ slug, exp: Date.now() + 1000 * 60 * 60 * 24 * 30 }); // 30 days
  res.set(
    'Set-Cookie',
    `magiim_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 60 * 24 * 30}${req.secure ? '; Secure' : ''}`
  );
}
function clearSessionCookie(res) {
  res.set('Set-Cookie', 'magiim_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}
function currentSlug(req) {
  const session = verify(parseCookies(req).magiim_session);
  return session ? session.slug : null;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function checkPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const check = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(check));
}

function slugify(s) {
  // ASCII-only on purpose: Hebrew (or any non-Latin) text in a URL path gets
  // percent-encoded by the browser, which breaks plain string comparisons
  // between the cookie session's slug and the slug parsed out of location.pathname.
  // Easiest robust fix: strip to safe ASCII and fall back to a generic word.
  return (
    (s || '')
      .toString()
      .trim()
      .normalize('NFKD')
      .replace(/[^\x00-\x7F]/g, '') // drop non-ASCII (Hebrew, accents, etc.)
      .replace(/[^a-zA-Z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40)
      .toLowerCase() || 'event'
  );
}

function normPhoneIL(p) {
  p = String(p || '').replace(/\D/g, '');
  if (p.startsWith('972')) p = '0' + p.slice(3);
  return p;
}
// matches accounts saved before phone numbers were normalized
const PHONE_SQL = "regexp_replace(regexp_replace(phone, '\\D', '', 'g'), '^972', '0')";

// simple in-memory brake on password guessing: 10 failed logins per 15 minutes
const loginFails = new Map();
function tooManyFails(key) {
  const now = Date.now();
  const rec = loginFails.get(key);
  if (!rec || now - rec.first > 15 * 60 * 1000) return false;
  return rec.count >= 10;
}
function noteFail(key) {
  const now = Date.now();
  const rec = loginFails.get(key);
  if (!rec || now - rec.first > 15 * 60 * 1000) loginFails.set(key, { first: now, count: 1 });
  else rec.count++;
  if (loginFails.size > 5000) loginFails.clear();
}

const RESERVED_SLUGS = new Set(['demo', 'api', 'e', 'signup', 'login', 'logout']);

app.use('/img', express.static(path.join(__dirname, 'public', 'img'), { maxAge: '7d' }));
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// --- Auth: signup / login / logout / me ---
app.post('/api/signup', async (req, res) => {
  if (rateLimited('signup:' + req.ip, 10, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const { name, password, eventTitle } = req.body || {};
    const phone = normPhoneIL((req.body || {}).phone);
    if (!name || !phone || typeof password !== 'string' || password.length < 8) {
      return res.status(400).json({ error: 'missing_or_weak_fields' });
    }
    if (!/^0\d{8,9}$/.test(phone)) return res.status(400).json({ error: 'bad_phone' });
    const existing = await pool.query(`SELECT 1 FROM event_owners WHERE ${PHONE_SQL} = $1`, [phone]);
    if (existing.rows.length) {
      return res.status(409).json({ error: 'phone_taken' });
    }
    let slug;
    for (let i = 0; i < 8; i++) {
      const candidate = `${slugify(eventTitle || name)}-${crypto.randomBytes(3).toString('hex')}`;
      if (RESERVED_SLUGS.has(candidate)) continue;
      const taken = await pool.query('SELECT 1 FROM event_owners WHERE slug = $1', [candidate]);
      if (!taken.rows.length) {
        slug = candidate;
        break;
      }
    }
    if (!slug) return res.status(500).json({ error: 'slug_generation_failed' });

    await pool.query(
      'INSERT INTO event_owners (slug, name, phone, password_hash) VALUES ($1, $2, $3, $4)',
      [slug, name, phone, hashPassword(password)]
    );
    await pool.query(
      `INSERT INTO event_state (slug, data) VALUES ($1, $2)
       ON CONFLICT (slug) DO NOTHING`,
      [
        slug,
        {
          ev: { hosts: eventTitle || name },
          guests: [],
          budget: [],
          tables: [],
          seatOf: {},
          designReqs: [],
          photos: [],
          tid: 0,
          bid: 1,
          cart: [],
          tier: 'm',
        },
      ]
    );
    setSessionCookie(req, res, slug);
    res.json({ ok: true, slug });
  } catch (err) {
    console.error('POST /api/signup error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { password } = req.body || {};
    const phone = normPhoneIL((req.body || {}).phone);
    if (!phone || typeof password !== 'string' || !password) return res.status(400).json({ error: 'missing_fields' });
    const key = req.ip + '|' + phone;
    if (tooManyFails(key)) return res.status(429).json({ error: 'too_many_attempts' });
    const { rows } = await pool.query(
      `SELECT slug, password_hash FROM event_owners WHERE ${PHONE_SQL} = $1`,
      [phone]
    );
    if (!rows.length || !checkPassword(password, rows[0].password_hash)) {
      noteFail(key);
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    loginFails.delete(key);
    setSessionCookie(req, res, rows[0].slug);
    res.json({ ok: true, slug: rows[0].slug });
  } catch (err) {
    console.error('POST /api/login error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/me', async (req, res) => {
  const slug = currentSlug(req);
  if (!slug) return res.status(401).json({ error: 'not_authenticated' });
  try {
    const { rows } = await pool.query('SELECT slug, name FROM event_owners WHERE slug = $1', [
      slug,
    ]);
    if (!rows.length) return res.status(401).json({ error: 'not_authenticated' });
    res.json({ slug: rows[0].slug, name: rows[0].name });
  } catch (err) {
    console.error('GET /api/me error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// --- API: event state, scoped by slug ---
//
// Security model:
//  * The event owner (signed-in session for this slug) reads and writes the full event.
//  * Everyone else (guests) gets only the public invitation (ev + gallery photos), plus
//    their OWN guest record when they open their personal link (?g=<token>).
//  * Guests never write the whole event. They write only through narrow endpoints:
//    POST /api/rsvp/:slug (their own answer) and POST /api/photos/:slug (gallery upload).
//  * The "demo" slug is never stored on the server (the demo lives in the visitor's browser).

function isOwner(req, slug) {
  return !!slug && slug !== 'demo' && currentSlug(req) === slug;
}
function newToken() {
  return crypto.randomBytes(9).toString('base64url');
}
function normPhone(p) {
  p = String(p || '').replace(/\D/g, '');
  if (p.startsWith('972')) p = '0' + p.slice(3);
  return p;
}
function str(v, max) {
  return v == null ? '' : String(v).slice(0, max);
}
function ensureTokens(guests) {
  const seen = new Set();
  for (const g of guests || []) {
    if (!g.token || seen.has(g.token)) g.token = newToken();
    seen.add(g.token);
  }
  return guests;
}
function publicGuest(g) {
  if (!g) return null;
  const { id, token, name, phone, invited, status, count, msg, meals, mealNote, consent } = g;
  return { id, token, name, phone, invited, status, count, msg, meals, mealNote, consent };
}
function publicView(data, token, withPhotos) {
  const guests = (data && data.guests) || [];
  const me = token ? guests.find((g) => g.token === token) : null;
  return {
    ev: (data && data.ev) || {},
    photos: withPhotos ? (data && data.photos) || [] : [],
    guests: me ? [publicGuest(me)] : [],
  };
}
const isPhoto = (p) => typeof p === 'string' && /^data:image\/(png|jpe?g|gif|webp|heic|heif);base64,[A-Za-z0-9+/=]+$/i.test(p);

app.get('/api/state/:slug/version', async (req, res) => {
  if (!isOwner(req, req.params.slug)) return res.status(401).json({ error: 'not_authenticated' });
  try {
    const { rows } = await pool.query('SELECT updated_at FROM event_state WHERE slug = $1', [req.params.slug]);
    res.json({ updatedAt: rows.length ? rows[0].updated_at : null });
  } catch (err) {
    console.error('GET /api/state/version error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/api/state/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (slug === 'demo') return res.json({ data: null });
  try {
    const { rows } = await pool.query(
      'SELECT data, updated_at FROM event_state WHERE slug = $1',
      [slug]
    );
    if (!rows.length) return res.status(404).json({ data: null });
    if (isOwner(req, slug)) {
      return res.json({ data: rows[0].data, updatedAt: rows[0].updated_at, owner: true });
    }
    res.json({ data: publicView(rows[0].data, str(req.query.g, 40), req.query.photos === '1'), owner: false });
  } catch (err) {
    console.error('GET /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Owner's dashboard save. Guests' answers can arrive on the server while the owner's
// tab holds an older copy, so for each guest we keep whichever RSVP is newer.
// A guest missing from the owner's copy was deleted by the owner - unless the guest
// was created on the server (self-RSVP through the shared link) after the copy the
// owner's tab last loaded (baseUpdatedAt), in which case the owner hasn't seen it yet.
const RSVP_FIELDS = ['status', 'count', 'msg', 'meals', 'mealNote', 'consent', 'at', 'name', 'phone'];
function mergeGuests(serverGuests, incomingGuests, baseMs) {
  const byIdServer = new Map((serverGuests || []).map((g) => [g.id, g]));
  const out = [];
  const clashes = [];
  const incomingIds = new Set();
  for (const inc of incomingGuests || []) {
    incomingIds.add(inc.id);
    let cur = byIdServer.get(inc.id);
    if (cur && cur.token && inc.token && cur.token !== inc.token) {
      clashes.push(cur); // a different guest (self-RSVP) got the same id: keep both
      cur = null;
    }
    if (!cur) { out.push(inc); continue; }
    const merged = { ...inc };
    if ((cur.at || 0) > (inc.at || 0)) {
      for (const k of RSVP_FIELDS) merged[k] = cur[k];
    }
    if (cur.token && !merged.token) merged.token = cur.token;
    out.push(merged);
  }
  for (const g of serverGuests || []) {
    if (!incomingIds.has(g.id) && (g.createdAt || 0) > baseMs) out.push(g);
  }
  let maxId = out.reduce((m, x) => Math.max(m, +x.id || 0), 0);
  for (const g of clashes) out.push({ ...g, id: ++maxId });
  return ensureTokens(out);
}
function mergePhotos(serverPhotos, incomingPhotos) {
  const set = new Set(serverPhotos || []);
  for (const p of incomingPhotos || []) if (isPhoto(p)) set.add(p);
  return [...set];
}

app.put('/api/state/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (!isOwner(req, slug)) return res.status(401).json({ error: 'not_authenticated' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT data FROM event_state WHERE slug = $1 FOR UPDATE',
      [slug]
    );
    const body = req.body || {};
    const incoming = body.data && typeof body.data === 'object' ? body.data : {};
    const baseMs = Date.parse(body.baseUpdatedAt) || 0;
    const current = (rows[0] && rows[0].data) || {};
    const merged = {
      ...incoming,
      guests: mergeGuests(current.guests, incoming.guests, baseMs),
      photos: mergePhotos(current.photos, incoming.photos),
    };
    if (merged.ev && typeof merged.ev === 'object') {
      for (const k of ['customImg', 'waImg', 'hallImg']) {
        if (merged.ev[k] && !isPhoto(merged.ev[k])) merged.ev[k] = '';
      }
      for (const k of Object.keys(merged.ev)) {
        if (typeof merged.ev[k] === 'string' && !/Img$/.test(k)) merged.ev[k] = merged.ev[k].slice(0, 2000);
      }
    }
    const up = await client.query(
      `INSERT INTO event_state (slug, data, updated_at)
       VALUES ($1, $2, now())
       ON CONFLICT (slug) DO UPDATE SET data = $2, updated_at = now()
       RETURNING updated_at`,
      [slug, merged]
    );
    await client.query('COMMIT');
    res.json({ ok: true, data: merged, updatedAt: up.rows[0].updated_at });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('PUT /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    client.release();
  }
});

app.delete('/api/state/:slug', async (req, res) => {
  if (!isOwner(req, req.params.slug)) return res.status(401).json({ error: 'not_authenticated' });
  try {
    await pool.query('DELETE FROM event_state WHERE slug = $1', [req.params.slug]);
    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Guest RSVP. With a personal token it updates only that guest. Without one (a shared
// link), it updates the guest with the same phone number, or adds a new guest.
app.post('/api/rsvp/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (slug === 'demo') return res.status(400).json({ error: 'demo' });
  const b = req.body || {};
  const status = b.status === 'yes' || b.status === 'no' ? b.status : null;
  if (!status || b.consent !== true) return res.status(400).json({ error: 'invalid' });
  if (rateLimited('rsvp:' + req.ip, 40, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    if (!rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    const data = rows[0].data;
    data.guests = data.guests || [];
    const token = str(b.token, 40);
    const phone = str(b.phone, 20).trim();
    let g = token ? data.guests.find((x) => x.token === token) : null;
    let matchedByPhone = false;
    if (!g && !token && normPhone(phone).length >= 9) {
      g = data.guests.find((x) => normPhone(x.phone) === normPhone(phone));
      // A shared-link answer must not rename a guest the owner put on the list.
      matchedByPhone = !!g && !g.selfAdded;
    }
    if (!g && token) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'guest_not_found' }); }
    if (!g && data.guests.length >= 2000) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'event_full' }); }
    if (!g) {
      const maxId = data.guests.reduce((m, x) => Math.max(m, +x.id || 0), 0);
      g = { id: maxId + 1, name: '', phone: '', side: '', invited: 1, status: 'pending', count: 0,
            reminded: 0, token: newToken(), createdAt: Date.now(), selfAdded: true };
      data.guests.push(g);
    }
    const name = matchedByPhone ? '' : str(b.name, 80).trim();
    const meals = Array.isArray(b.meals) ? b.meals.slice(0, 20).map((m) => str(m, 40)) : null;
    let count = status === 'yes' ? Math.round(+b.count || 1) : 0;
    count = Math.max(0, Math.min(20, count));
    // A guest the owner listed can't confirm more people than the owner invited.
    if (!g.selfAdded && +g.invited > 0) count = Math.min(count, +g.invited);
    Object.assign(g, {
      name: name || g.name,
      phone: matchedByPhone ? g.phone : phone || g.phone,
      msg: str(b.msg, 500),
      meals: status === 'yes' ? meals : null,
      mealNote: str(b.mealNote, 200),
      status,
      count,
      consent: true,
      at: Date.now(),
    });
    if (g.selfAdded && status === 'yes') g.invited = Math.max(g.invited || 1, count);
    await client.query('UPDATE event_state SET data = $2, updated_at = now() WHERE slug = $1', [slug, data]);
    await client.query('COMMIT');
    // A shared-link answer that matched a listed guest by phone gets no token or details
    // back, so knowing someone's phone number doesn't reveal their name or personal link.
    res.json(matchedByPhone ? { ok: true } : { ok: true, guest: publicGuest(g) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/rsvp error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    client.release();
  }
});

// Gallery upload (guests and owner). Images only, one at a time.
app.post('/api/photos/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (slug === 'demo') return res.status(400).json({ error: 'demo' });
  const img = (req.body || {}).img;
  if (!isPhoto(img) || img.length > 6 * 1024 * 1024) return res.status(400).json({ error: 'invalid_image' });
  if (rateLimited('photo:' + req.ip, 30, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const cnt = await pool.query(`SELECT jsonb_array_length(COALESCE(data->'photos','[]'::jsonb)) AS n FROM event_state WHERE slug = $1`, [slug]);
    if (!cnt.rows.length) return res.status(404).json({ error: 'not_found' });
    if (cnt.rows[0].n >= 300) return res.status(409).json({ error: 'gallery_full' });
    const { rowCount } = await pool.query(
      `UPDATE event_state SET data = jsonb_set(data, '{photos}', COALESCE(data->'photos', '[]'::jsonb) || to_jsonb($2::text)), updated_at = now()
       WHERE slug = $1`,
      [slug, img]
    );
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true });
  } catch (err) {
    console.error('POST /api/photos error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// SPA routes: bare /, /signup, /login, and /e/<slug>/... all serve the same page,
// with the og:title/og:description swapped in per event so a WhatsApp link to an
// invitation shows a real preview card (name, date, venue) instead of a bare link.
const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const DEFAULT_OG_TITLE = 'מגיעים · אישורי הגעה לאירועים';
const DEFAULT_OG_DESC = 'אישורי הגעה, סידורי הושבה ותקציב - הכל במקום אחד.';
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function renderIndex(title, desc) {
  const t = escapeHtml(title), d = escapeHtml(desc);
  return INDEX_HTML.replace(/__OG_TITLE__/g, () => t).replace(/__OG_DESC__/g, () => d);
}
// Site-owner (you, as the builder of the site - not a single event's owner) admin
// panel: lists every signed-up event across the whole platform. Protected separately
// from per-event owner login, with its own password (ADMIN_USER/ADMIN_PASS).
function requireSiteAdmin(req, res, next) {
  const hdr = req.headers.authorization || '';
  const [scheme, encoded] = hdr.split(' ');
  if (scheme === 'Basic' && encoded && process.env.ADMIN_USER && process.env.ADMIN_PASS) {
    const [u, p] = Buffer.from(encoded, 'base64').toString().split(':');
    if (u === process.env.ADMIN_USER && p === process.env.ADMIN_PASS) return next();
  }
  res.set('WWW-Authenticate', 'Basic realm="magiim site admin"');
  res.status(401).send('Authentication required');
}
app.get('/admin', requireSiteAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.get('/api/admin/events', requireSiteAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query(`
      SELECT o.slug, o.name, o.phone, o.created_at, s.data, s.updated_at
      FROM event_owners o
      LEFT JOIN event_state s ON s.slug = o.slug
      ORDER BY o.created_at DESC
    `);
    const events = rows.map(r => {
      const guests = (r.data && r.data.guests) || [];
      const ev = (r.data && r.data.ev) || {};
      return {
        slug: r.slug,
        ownerName: r.name,
        ownerPhone: r.phone,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        eventTitle: ev.hosts || null,
        guestCount: guests.length,
        rsvpYes: guests.filter(g => g.status === 'yes').length,
        rsvpNo: guests.filter(g => g.status === 'no').length,
        rsvpPending: guests.filter(g => !g.status || g.status === 'pending').length,
        photoCount: ((r.data && r.data.photos) || []).length
      };
    });
    const now = new Date();
    const signupsThisMonth = rows.filter(r => {
      const d = new Date(r.created_at);
      return d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth();
    }).length;
    const totals = {
      totalSignups: rows.length,
      signupsThisMonth,
      totalEvents: rows.length,
      totalGuestsInvited: events.reduce((s, e) => s + e.guestCount, 0),
      totalRsvpYes: events.reduce((s, e) => s + e.rsvpYes, 0),
      // No payment integration exists yet (site launched free) - this is real, not a placeholder.
      payingCustomers: 0,
      revenueThisMonth: 0
    };
    res.json({ events, totals });
  } catch (err) {
    console.error('GET /api/admin/events error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get(['/', '/signup', '/login'], (req, res) => {
  res.set('Cache-Control', 'no-cache');
  res.send(renderIndex(DEFAULT_OG_TITLE, DEFAULT_OG_DESC));
});
app.get(['/e/:slug', '/e/:slug/*'], async (req, res) => {
  let title = DEFAULT_OG_TITLE, desc = DEFAULT_OG_DESC;
  try {
    const { rows } = await pool.query('SELECT data FROM event_state WHERE slug = $1', [req.params.slug]);
    const ev = rows[0] && rows[0].data && rows[0].data.ev;
    if (ev && ev.hosts) {
      title = `הזמנה מ${ev.hosts}`;
      const parts = [];
      if (ev.date) { try { parts.push(new Date(ev.date + 'T12:00').toLocaleDateString('he-IL', { weekday: 'long', day: 'numeric', month: 'long' })); } catch (e) {} }
      if (ev.venue) parts.push(ev.venue);
      desc = (parts.length ? parts.join(' · ') + ' - ' : '') + 'לחצו לאישור הגעה';
    }
  } catch (err) {
    console.error('og lookup error', err);
  }
  res.set('Cache-Control', 'no-cache');
  res.send(renderIndex(title, desc));
});

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`magiim server listening on ${PORT}`));
  })
  .catch((err) => {
    console.error('Failed to init DB', err);
    process.exit(1);
  });

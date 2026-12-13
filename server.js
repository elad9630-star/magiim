const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-insecure-secret-change-me';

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

app.use(express.json({ limit: '15mb' }));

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
  if (!crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}
function setSessionCookie(res, slug) {
  const token = sign({ slug, exp: Date.now() + 1000 * 60 * 60 * 24 * 30 }); // 30 days
  res.set(
    'Set-Cookie',
    `magiim_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 60 * 24 * 30}`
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

const RESERVED_SLUGS = new Set(['demo', 'api', 'e', 'signup', 'login', 'logout']);

app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// --- Auth: signup / login / logout / me ---
app.post('/api/signup', async (req, res) => {
  try {
    const { name, phone, password, eventTitle } = req.body || {};
    if (!name || !phone || !password || password.length < 4) {
      return res.status(400).json({ error: 'missing_or_weak_fields' });
    }
    const existing = await pool.query('SELECT 1 FROM event_owners WHERE phone = $1', [phone]);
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
    setSessionCookie(res, slug);
    res.json({ ok: true, slug });
  } catch (err) {
    console.error('POST /api/signup error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { phone, password } = req.body || {};
    if (!phone || !password) return res.status(400).json({ error: 'missing_fields' });
    const { rows } = await pool.query(
      'SELECT slug, password_hash FROM event_owners WHERE phone = $1',
      [phone]
    );
    if (!rows.length || !checkPassword(password, rows[0].password_hash)) {
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    setSessionCookie(res, rows[0].slug);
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

// --- API: shared event state, scoped by slug ---
app.get('/api/state/:slug', async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT data, updated_at FROM event_state WHERE slug = $1',
      [req.params.slug]
    );
    if (!rows.length) return res.json({ data: null });
    res.json({ data: rows[0].data, updatedAt: rows[0].updated_at });
  } catch (err) {
    console.error('GET /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Note: left open (no auth) so guest actions (RSVP, gallery upload, design
// requests, check-in) keep working without an account.
//
// Every browser tab (the owner's dashboard and every guest's invite page)
// periodically saves its own full local copy of the event. Several people
// can have the page open at once, each with a different local copy. A
// naive "overwrite the whole blob" save means whichever tab's autosave
// timer fires LAST wins - silently erasing every other guest's RSVP that
// happened in between. We merge the two fields guests actually write to
// concurrently (guests: RSVP + check-in, photos: gallery uploads) instead
// of blindly replacing them.
function mergeGuests(serverGuests, incomingGuests) {
  const byId = new Map((serverGuests || []).map(g => [g.id, g]));
  for (const inc of (incomingGuests || [])) {
    const cur = byId.get(inc.id);
    if (!cur) { byId.set(inc.id, inc); continue; }
    let merged = { ...cur };
    // RSVP fields: take whichever side answered most recently (never regress to an older answer)
    if ((inc.at || 0) >= (cur.at || 0)) {
      merged = { ...merged, status: inc.status, count: inc.count, msg: inc.msg,
        meals: inc.meals, mealNote: inc.mealNote, consent: inc.consent, at: inc.at };
      if (inc.name) merged.name = inc.name;
      if (inc.phone) merged.phone = inc.phone;
    }
    // Check-in: take whichever side checked in most recently
    if (inc.arrivedAt && (!cur.arrivedAt || inc.arrivedAt >= cur.arrivedAt)) {
      merged.arrived = inc.arrived; merged.arrivedAt = inc.arrivedAt;
    }
    // Owner-side bookkeeping (roster edits, reminders, invite-sent flag): take incoming,
    // it only changes from the owner's own dashboard anyway.
    for (const k of ['side','invited','reminded','invSent','calledAt']) {
      if (inc[k] !== undefined) merged[k] = inc[k];
    }
    byId.set(inc.id, merged);
  }
  return [...byId.values()];
}
function mergePhotos(serverPhotos, incomingPhotos) {
  const set = new Set(serverPhotos || []);
  for (const p of (incomingPhotos || [])) set.add(p);
  return [...set];
}
app.put('/api/state/:slug', async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT data FROM event_state WHERE slug = $1 FOR UPDATE',
      [req.params.slug]
    );
    const incoming = req.body || {};
    const current = rows[0] && rows[0].data;
    const merged = current
      ? { ...incoming, guests: mergeGuests(current.guests, incoming.guests), photos: mergePhotos(current.photos, incoming.photos) }
      : incoming;
    await client.query(
      `INSERT INTO event_state (slug, data, updated_at)
       VALUES ($1, $2, now())
       ON CONFLICT (slug) DO UPDATE SET data = $2, updated_at = now()`,
      [req.params.slug, merged]
    );
    await client.query('COMMIT');
    res.json({ ok: true, data: merged });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('PUT /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    client.release();
  }
});

app.delete('/api/state/:slug', async (req, res) => {
  try {
    await pool.query('DELETE FROM event_state WHERE slug = $1', [req.params.slug]);
    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE /api/state error', err);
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
  return INDEX_HTML.replace(/__OG_TITLE__/g, escapeHtml(title)).replace(/__OG_DESC__/g, escapeHtml(desc));
}
app.get(['/', '/signup', '/login'], (req, res) => {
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

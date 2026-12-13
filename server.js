const express = require('express');
const path = require('path');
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

// --- Temporary preview gate: blocks everyone until PREVIEW_USER/PREVIEW_PASS are removed ---
const PREVIEW_USER = process.env.PREVIEW_USER;
const PREVIEW_PASS = process.env.PREVIEW_PASS;
if (PREVIEW_USER && PREVIEW_PASS) {
  app.use((req, res, next) => {
    const hdr = req.headers.authorization || '';
    const [scheme, encoded] = hdr.split(' ');
    if (scheme === 'Basic' && encoded) {
      const [u, p] = Buffer.from(encoded, 'base64').toString().split(':');
      if (u === PREVIEW_USER && p === PREVIEW_PASS) return next();
    }
    res.set('WWW-Authenticate', 'Basic realm="magiim preview"');
    res.status(401).send('Authentication required');
  });
}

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

app.use(express.static(path.join(__dirname, 'public')));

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
// requests, check-in) keep working without an account. Real hardening
// (splitting guest-writable fields from owner-only fields) is a follow-up.
app.put('/api/state/:slug', async (req, res) => {
  try {
    await pool.query(
      `INSERT INTO event_state (slug, data, updated_at)
       VALUES ($1, $2, now())
       ON CONFLICT (slug) DO UPDATE SET data = $2, updated_at = now()`,
      [req.params.slug, req.body]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('PUT /api/state error', err);
    res.status(500).json({ error: 'server_error' });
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

// SPA routes: bare /, /signup, /login, and /e/<slug>/... all serve the same page
app.get(['/', '/signup', '/login', '/e/:slug', '/e/:slug/*'], (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`magiim server listening on ${PORT}`));
  })
  .catch((err) => {
    console.error('Failed to init DB', err);
    process.exit(1);
  });

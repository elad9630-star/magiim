const express = require('express');
const path = require('path');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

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
app.use(express.static(path.join(__dirname, 'public')));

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

// SPA routes: /e/<slug> and /e/<slug>/... and bare / all serve the same page
app.get(['/', '/e/:slug', '/e/:slug/*'], (req, res) => {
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

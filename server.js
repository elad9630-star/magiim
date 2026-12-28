const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const zlib = require('zlib');
const { Pool } = require('pg');
const compression = require('compression');

process.on('unhandledRejection', (err) => console.error('unhandledRejection', err));
process.on('uncaughtException', (err) => console.error('uncaughtException', err));

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
// Old address: when REDIRECT_TO is set (e.g. https://vanue.onrender.com), every request
// is sent on to the same path there, so links that were already shared keep working.
const REDIRECT_TO = (process.env.REDIRECT_TO || '').replace(/\/+$/, '');
if (/^https:\/\/[a-z0-9.-]+$/i.test(REDIRECT_TO)) {
  const toHost = REDIRECT_TO.replace(/^https:\/\//, '').toLowerCase();
  app.use((req, res, next) => {
    // a custom domain on this same service is the target itself: never redirect it to itself
    if (req.path === '/healthz' || String(req.hostname).toLowerCase() === toHost) return next();
    res.redirect(301, REDIRECT_TO + req.originalUrl);
  });
}
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-insecure-secret-change-me';
if (process.env.RENDER && !process.env.SESSION_SECRET) {
  console.error('SESSION_SECRET is not set - refusing to start (owner logins could be forged).');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: /render\.com|supabase\.com/.test(process.env.DATABASE_URL || '')
    ? { rejectUnauthorized: false }
    : false,
  max: 5,
  connectionTimeoutMillis: 10000,
  query_timeout: 20000,
});
pool.on('error', (e) => console.error('pg idle client error', e.message));

// session version per owner: logout bumps it so every older cookie stops working
const sessionVer = new Map();
// event approval: new events start 'pending' until the site admin approves them.
// Guests can open only 'approved' events; 'rejected' and 'closed' are shut for guests too.
const eventStatus = new Map();
const EVENT_STATUSES = new Set(['pending', 'approved', 'rejected', 'closed']);
function guestBlocked(slug) {
  const st = eventStatus.get(slug);
  if (!st) return 'missing'; // no owner row: never open to guests
  return st !== 'approved' ? st : null;
}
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
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS session_ver INTEGER NOT NULL DEFAULT 0');
  // events that existed before approval was added stay open ('approved' default)
  await pool.query("ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'approved'");
  // one-time password reset link made by the site admin (only a hash is kept)
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS reset_hash TEXT');
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS reset_exp TIMESTAMPTZ');
  // paid add-ons this event has (comma list); checked only when PAYWALL=1
  await pool.query("ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS features TEXT NOT NULL DEFAULT ''");
  // the package the event paid for (s/m/l); '' = none yet. Set only by a confirmed payment or the site admin.
  await pool.query("ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT ''");
  // events the site admin opened with a package: their package and add-ons are enforced (older events stay fully open)
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS managed BOOLEAN NOT NULL DEFAULT false');
  // when the event owner accepted the terms in the site (proof), and which version
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS terms_at TIMESTAMPTZ');
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS terms_ver TEXT');
  // an account the site admin opened with a temporary password must set its own password on first login
  await pool.query('ALTER TABLE event_owners ADD COLUMN IF NOT EXISTS must_change_pw BOOLEAN NOT NULL DEFAULT false');
  (await pool.query('SELECT slug FROM event_owners WHERE must_change_pw')).rows.forEach((r) => mustChangePw.add(r.slug));
  (await pool.query('SELECT slug FROM event_owners WHERE terms_ver = $1', [TERMS_VERSION])).rows.forEach((r) => termsOkSet.add(r.slug));
  const sv = await pool.query('SELECT slug, session_ver, status, features, tier, managed FROM event_owners');
  sv.rows.forEach((r) => { sessionVer.set(r.slug, r.session_ver); eventStatus.set(r.slug, r.status); eventFeatures.set(r.slug, parseFeatures(r.features)); tierCache.set(r.slug, r.tier || ''); if (r.managed) managedSet.add(r.slug); });
  await pool.query(`
    CREATE TABLE IF NOT EXISTS event_photos (
      id BIGSERIAL PRIMARY KEY,
      slug TEXT NOT NULL,
      mime TEXT NOT NULL,
      bytes BYTEA NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  await pool.query('CREATE INDEX IF NOT EXISTS event_photos_slug ON event_photos (slug, id)');
  // events the owner deleted: a restore from an older backup must not bring them back
  await pool.query('CREATE TABLE IF NOT EXISTS deleted_slugs (slug TEXT PRIMARY KEY, deleted_at TIMESTAMPTZ NOT NULL DEFAULT now())');
  // site admin's own business tools (new tables only; nothing existing changes)
  await pool.query(`CREATE TABLE IF NOT EXISTS event_payments (slug TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'unpaid', amount INTEGER, paid_on DATE, note TEXT, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS leads (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, phone TEXT, source TEXT, stage TEXT NOT NULL DEFAULT 'new', follow_up DATE, note TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS reviews (id BIGSERIAL PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, event_type TEXT, rating SMALLINT NOT NULL, body TEXT NOT NULL, approved BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS admin_reminders (key TEXT PRIMARY KEY, done_at TIMESTAMPTZ, pushed_at TIMESTAMPTZ)`);
  // One-time move of photos that were stored inside the event JSON into event_photos.
  try {
    const { rows } = await pool.query(
      `SELECT slug FROM event_state WHERE jsonb_typeof(data->'photos') = 'array' AND jsonb_array_length(data->'photos') > 0`
    );
    for (const { slug } of rows) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const r = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
        const photos = (r.rows[0] && r.rows[0].data.photos) || [];
        let moved = 0;
        for (const p of photos) {
          const d = decodePhoto(p);
          if (!d) continue;
          await client.query('INSERT INTO event_photos (slug, mime, bytes) VALUES ($1, $2, $3)', [slug, d.mime, d.bytes]);
          moved++;
        }
        await client.query(`UPDATE event_state SET data = data - 'photos' WHERE slug = $1`, [slug]);
        await client.query('COMMIT');
        console.log(`moved ${moved} photos for ${slug}`);
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        console.error('photo migration failed for', slug, e);
      } finally {
        client.release();
      }
    }
  } catch (e) {
    console.error('photo migration error', e);
  }
}
const EVENT_IMG_MAX = 2.5 * 1024 * 1024; // one invitation picture inside the event, as base64 text
const PHOTO_MAX_BYTES = 2 * 1024 * 1024;     // one photo after the browser shrinks it
const EVENT_PHOTOS_MAX_BYTES = 40 * 1024 * 1024; // whole gallery of one event (photos in the database)
const R2_EVENT_MAX_PHOTOS = 1500;                  // one event's gallery in R2 (about 600 MB of shrunk photos)
const R2_EVENT_MAX_BYTES = 800 * 1024 * 1024;
const R2_TOTAL_MAX_BYTES = 9.5 * 1024 * 1024 * 1024; // stays under R2's free 10 GB
// --- Cloudflare R2 (S3-compatible storage) for gallery photos ---
// On only when R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY and R2_BUCKET are all set; otherwise
// photos stay in the database as before. The bucket stays private: the site checks who may see a photo,
// then sends the browser to a short-lived signed link. A photo in R2 is a row in event_photos with empty
// bytes and its size in the mime field ("image/jpeg; r2size=12345"), so the table itself is unchanged.
const R2 = (() => {
  const a = String(process.env.R2_ACCOUNT_ID || '').trim(), k = String(process.env.R2_ACCESS_KEY_ID || '').trim();
  const s = String(process.env.R2_SECRET_ACCESS_KEY || '').trim(), b = String(process.env.R2_BUCKET || '').trim();
  if (!/^[a-f0-9]{32}$/i.test(a) || !k || !s || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(b)) return null;
  // R2_ENDPOINT is optional, for a bucket in the EU jurisdiction (https://<account>.eu.r2.cloudflarestorage.com)
  let base;
  try { base = new URL(String(process.env.R2_ENDPOINT || '').trim() || `https://${a}.r2.cloudflarestorage.com`); } catch (e) { return null; }
  if (base.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(base.hostname)) return null; // https only (plain http only for a local test)
  return { origin: base.origin, host: base.host, key: k, secret: s, bucket: b, region: 'auto', service: 's3' };
})();
const sha256hex = (d) => crypto.createHash('sha256').update(d).digest('hex');
const hmac = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
const rfc3986 = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
// AWS Signature Version 4. cfg: { host, key, secret, region, service }. Returns the signature parts.
function sigV4(cfg, { method, path, query = {}, headers = {}, payloadHash, amzDate }) {
  const date = amzDate.slice(0, 8);
  const scope = `${date}/${cfg.region}/${cfg.service}/aws4_request`;
  const hk = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const hv = Object.fromEntries(Object.entries(headers).map(([h, v]) => [h.toLowerCase(), String(v).trim().replace(/\s+/g, ' ')]));
  const canonHeaders = hk.map((h) => `${h}:${hv[h]}\n`).join('');
  const signedHeaders = hk.join(';');
  const canonQuery = Object.keys(query).sort().map((q) => `${rfc3986(q)}=${rfc3986(query[q])}`).join('&');
  const canonReq = [method, path, canonQuery, canonHeaders, signedHeaders, payloadHash].join('\n');
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonReq)].join('\n');
  const kSig = hmac(hmac(hmac(hmac('AWS4' + cfg.secret, date), cfg.region), cfg.service), 'aws4_request');
  return { signature: crypto.createHmac('sha256', kSig).update(toSign).digest('hex'), scope, signedHeaders, canonQuery };
}
const amzNow = () => new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
const r2Key = (slug, id) => `photos/${slug}/${id}`;
const r2Path = (key) => '/' + R2.bucket + '/' + key.split('/').map(rfc3986).join('/');
async function r2Request(method, key, body, contentType) {
  const amzDate = amzNow(), path = r2Path(key);
  const payloadHash = body ? sha256hex(body) : sha256hex('');
  const headers = { host: R2.host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate };
  if (contentType) headers['content-type'] = contentType;
  const { signature, scope, signedHeaders } = sigV4(R2, { method, path, headers, payloadHash, amzDate });
  const h = { ...headers, Authorization: `AWS4-HMAC-SHA256 Credential=${R2.key}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}` };
  delete h.host;
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 20000);
  try { return await fetch(`${R2.origin}${path}`, { method, headers: h, body: body || undefined, signal: ctrl.signal }); }
  finally { clearTimeout(t); }
}
async function r2Put(key, bytes, mime) { const r = await r2Request('PUT', key, bytes, mime); if (!r.ok) throw new Error('R2 PUT ' + r.status); }
async function r2Get(key) { const r = await r2Request('GET', key); if (!r.ok) throw new Error('R2 GET ' + r.status); return Buffer.from(await r.arrayBuffer()); }
async function r2Delete(key) { const r = await r2Request('DELETE', key); if (!r.ok && r.status !== 404) throw new Error('R2 DELETE ' + r.status); }
// A signed link to one photo that works for a few minutes only.
function r2SignedUrl(key, seconds = 600, cfg = R2, amzDate = amzNow()) {
  const path = cfg === R2 ? r2Path(key) : key;
  const query = { 'X-Amz-Algorithm': 'AWS4-HMAC-SHA256', 'X-Amz-Credential': `${cfg.key}/${amzDate.slice(0, 8)}/${cfg.region}/${cfg.service}/aws4_request`,
    'X-Amz-Date': amzDate, 'X-Amz-Expires': String(seconds), 'X-Amz-SignedHeaders': 'host' };
  const { signature, canonQuery } = sigV4(cfg, { method: 'GET', path, query, headers: { host: cfg.host }, payloadHash: 'UNSIGNED-PAYLOAD', amzDate });
  return `${cfg.origin || 'https://' + cfg.host}${path}?${canonQuery}&X-Amz-Signature=${signature}`;
}
const r2SizeOf = (mime) => { const m = /;\s*r2size=(\d+)/.exec(mime || ''); return m ? +m[1] : null; };
const plainMime = (mime) => String(mime || '').split(';')[0].trim();
// best effort: a photo whose row is gone but whose file stays in R2 only takes space, it can't be seen
function r2DeleteMany(slug, ids) {
  if (!R2 || !ids.length) return;
  (async () => { for (const id of ids) { try { await r2Delete(r2Key(slug, id)); } catch (e) { console.warn('R2 delete failed', slug, id, e.message); } } })();
}
async function r2IdsOf(q, slug) {
  return (await q.query("SELECT id FROM event_photos WHERE slug = $1 AND mime LIKE '%r2size=%'", [slug])).rows.map((r) => r.id);
}
function decodePhoto(p) {
  const m = typeof p === 'string' && /^data:image\/(png|jpe?g|gif|webp);base64,([A-Za-z0-9+/=]+)$/i.exec(p);
  if (!m) return null;
  const bytes = Buffer.from(m[2], 'base64');
  return { mime: 'image/' + m[1].toLowerCase().replace('jpg', 'jpeg'), bytes };
}
// the file itself must start like a PNG, JPEG, GIF or WebP (not only claim to be one)
function looksLikeImage(b) {
  if (!b || b.length < 12) return false;
  const hex = b.subarray(0, 4).toString('hex');
  return hex === '89504e47' || hex.startsWith('ffd8ff') || b.subarray(0, 4).toString('latin1') === 'GIF8' ||
    (b.subarray(0, 4).toString('latin1') === 'RIFF' && b.subarray(8, 12).toString('latin1') === 'WEBP');
}
async function photoUrls(slug) {
  const { rows } = await pool.query('SELECT id FROM event_photos WHERE slug = $1 ORDER BY id', [slug]);
  return rows.map((r) => `/api/photos/${encodeURIComponent(slug)}/${r.id}`);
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
    'Strict-Transport-Security': 'max-age=15552000',
    // only directives that can't break the page's inline scripts, styles or fonts
    'Content-Security-Policy': "base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'",
  });
  next();
});
// Big bodies only where the owner saves the event or someone uploads a photo.
const bigJson = express.json({ limit: '15mb' });
const smallJson = express.json({ limit: '100kb' });
const photoJson = express.json({ limit: '3mb' });
app.use((req, res, next) => {
  const statePut = req.method === 'PUT' && req.path.startsWith('/api/state/');
  const photoPost = req.method === 'POST' && req.path.startsWith('/api/photos/');
  if (statePut) {
    let slug = ''; try { slug = decodeURIComponent(req.path.split('/')[3] || ''); } catch (e) {}
    if (!isOwner(req, slug)) return res.status(401).json({ error: 'not_authenticated' });
    { const ob = ownerBlocked(req, slug); if (ob) return res.status(403).json(ob); }
    return (guestBlocked(slug) ? photoJson : bigJson)(req, res, next);
  }
  if (req.method === 'POST' && req.path === '/api/wa/webhook') return express.raw({ type: '*/*', limit: '1mb' })(req, res, next);
  if (photoPost) {
    let slug = ''; try { slug = decodeURIComponent(req.path.split('/')[3] || ''); } catch (e) {}
    if (slug !== 'demo' && guestBlocked(slug)) return res.status(403).json({ error: 'event_inactive' });
    // guests at the venue share one Wi-Fi address; the gallery's own limit (300 photos / 40 MB) stops abuse
    if (rateLimited('photo:' + req.ip + ':' + slug, 400, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
    return photoJson(req, res, next);
  }
  return smallJson(req, res, next);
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
    try { out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } catch (e) { /* bad cookie: ignore */ }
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
function setSessionCookie(req, res, slug, adm) {
  // a session the site admin opened from /admin is marked as his and lasts 12 hours (like his admin cookie),
  // so after his admin cookie runs out he is still never taken for the customer (terms, password)
  const maxAge = adm ? 12 * 60 * 60 : 60 * 60 * 24 * 30; // seconds
  const token = sign({ slug, v: sessionVer.get(slug) || 0, exp: Date.now() + maxAge * 1000, ...(adm ? { adm: 1 } : {}) });
  // append, not set: the admin route may already have set his vanue_admin cookie on this response
  res.append(
    'Set-Cookie',
    `magiim_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${req.secure ? '; Secure' : ''}`
  );
}
function clearSessionCookie(res) {
  res.set('Set-Cookie', 'magiim_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}
function currentSlug(req) {
  const session = verify(parseCookies(req).magiim_session);
  if (!session || typeof session.slug !== 'string') return null;
  if (!sessionVer.has(session.slug)) return null; // deleted or unknown event
  if ((session.v || 0) !== sessionVer.get(session.slug)) return null;
  return session.slug;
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

const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));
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
  if (p.startsWith('00')) p = p.slice(2);
  if (p.startsWith('972')) p = '0' + p.slice(3).replace(/^0+/, '');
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
  if (loginFails.size > 5000) {
    for (const [k, v] of loginFails) if (now - v.first > 15 * 60 * 1000) loginFails.delete(k);
  }
}

const RESERVED_SLUGS = new Set(['demo', 'api', 'e', 'signup', 'login', 'logout', 'terms', 'privacy', 'accessibility']);
// bump when the terms text changes: owners are asked to accept the new version on their next visit
const TERMS_VERSION = '2026-12-14';

// --- health check (no DB) and public business/contact details from env vars ---
app.get('/healthz', (req, res) => { res.set('Cache-Control', 'no-store'); res.json({ ok: true }); });
const envStr = (k, max = 120) => String(process.env[k] || '').trim().slice(0, max);
app.get('/api/site-info', (req, res) => {
  res.set('Cache-Control', 'no-cache');
  res.json({
    businessLabel: envStr('BUSINESS_ID_LABEL', 20),
    businessId: envStr('BUSINESS_ID', 30),
    contactEmail: envStr('CONTACT_EMAIL') || 'byvanue@gmail.com',
    contactPhone: envStr('CONTACT_PHONE', 30),
    a11yName: envStr('A11Y_NAME'),
    a11yPhone: envStr('A11Y_PHONE', 30),
    a11yEmail: envStr('A11Y_EMAIL'),
    businessName: envStr('BUSINESS_NAME', 80),
    businessAddress: envStr('BUSINESS_ADDRESS', 160),
    vatNote: envStr('VAT_NOTE', 80),
    signupOpen: signupOpen(),
    contactWhatsapp: envStr('CONTACT_WHATSAPP', 20).replace(/\D/g, '').replace(/^0/, '972'),
  });
});

// --- daily backup export ---
// Only the backup job (private repo magiim-backup) can call this: it signs a timestamp with the
// backup private key. The answer is encrypted with the backup public key, so only someone with
// the backup passphrase can open it. Photos are included while they stay under BACKUP_PHOTO_MB.
let BACKUP_PUB = null;
try { BACKUP_PUB = crypto.createPublicKey(fs.readFileSync(path.join(__dirname, 'backup-public.pem'))); } catch (e) { console.warn('backup key missing'); }
app.get('/api/backup-export', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!BACKUP_PUB) return res.status(503).json({ error: 'not_configured' });
  if (rateLimited('backup:' + req.ip, 6, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  const ts = Number(req.get('x-backup-ts'));
  const sig = String(req.get('x-backup-sig') || '');
  let ok = false;
  try {
    ok = Number.isFinite(ts) && Math.abs(Date.now() / 1000 - ts) < 300 &&
      crypto.verify('sha256', Buffer.from('magiim-backup:' + ts), BACKUP_PUB, Buffer.from(sig, 'base64'));
  } catch (e) { ok = false; }
  if (!ok) return res.status(403).json({ error: 'forbidden' });
  try {
    const limitMb = Number(process.env.BACKUP_PHOTO_MB || 40);
    const owners = (await pool.query('SELECT slug, name, phone, password_hash, created_at, session_ver, status, tier, features, managed, terms_at, terms_ver FROM event_owners')).rows;
    const deleted = (await pool.query('SELECT slug, deleted_at FROM deleted_slugs')).rows;
    const payments = (await pool.query('SELECT * FROM event_payments')).rows;
    const leads = (await pool.query('SELECT * FROM leads')).rows;
    const reviews = (await pool.query('SELECT * FROM reviews')).rows;
    const states = (await pool.query('SELECT slug, data, updated_at FROM event_state')).rows;
    const pc = (await pool.query('SELECT count(*)::int AS n, coalesce(sum(octet_length(bytes)),0)::bigint AS b FROM event_photos')).rows[0];
    const photosIncluded = Number(pc.b) <= limitMb * 1048576;
    let photos = [];
    if (photosIncluded) {
      photos = (await pool.query('SELECT id, slug, mime, bytes, created_at FROM event_photos ORDER BY id')).rows
        .map((r) => ({ ...r, bytes: '\\x' + r.bytes.toString('hex') }));
    }
    const plain = zlib.gzipSync(Buffer.from(JSON.stringify({
      made_at: new Date().toISOString(),
      counts: { owners: owners.length, events: states.length, photos: pc.n },
      photos_included: photosIncluded,
      event_owners: owners, event_state: states, event_photos: photos, deleted_slugs: deleted,
      event_payments: payments, leads, reviews,
    })));
    photos = null;
    const key = crypto.randomBytes(32), iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([c.update(plain), c.final()]);
    res.json({
      v: 1,
      key: crypto.publicEncrypt({ key: BACKUP_PUB, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, key).toString('base64'),
      iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: data.toString('base64'),
    });
  } catch (err) {
    console.error('backup export error', err.message);
    res.status(500).json({ error: 'export_failed' });
  }
});

// Only the public marketing pages may appear on Google. Invitation pages, the guest and
// owner pages, the admin and the API are all marked noindex (guests with a link still open them).
const INDEXABLE = new Set(['/', '/terms', '/privacy', '/accessibility']);
app.use((req, res, next) => {
  if (!INDEXABLE.has(req.path) && !req.path.startsWith('/img/') && req.path !== '/robots.txt' && req.path !== '/sitemap.xml') res.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
  next();
});
app.get('/robots.txt', (req, res) => {
  res.type('text/plain').send('User-agent: *\nDisallow: /api/\nDisallow: /admin\nAllow: /\n\nSitemap: ' + siteUrl(req) + '/sitemap.xml\n');
});
// Only the public pages that may appear on Google.
app.get('/sitemap.xml', (req, res) => {
  const base = siteUrl(req);
  const urls = [['/', '1.0'], ['/terms', '0.3'], ['/privacy', '0.3'], ['/accessibility', '0.3']];
  res.type('application/xml').set('Cache-Control', 'public, max-age=3600').send('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.map(([u, pr]) => `  <url><loc>${base}${u}</loc><priority>${pr}</priority></url>`).join('\n') + '\n</urlset>\n');
});
app.use('/img', express.static(path.join(__dirname, 'public', 'img'), { maxAge: '7d' }));
app.get('/admin.html', (req, res) => res.redirect('/admin'));
// The admin page is served only behind the admin login, also for encoded paths like /%61dmin.html.
app.use((req, res, next) => {
  let p = req.path; try { p = decodeURIComponent(p); } catch (e) {}
  if (/admin\.html/i.test(p)) return res.redirect('/admin');
  next();
});
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// --- Auth: signup / login / logout / me ---
// Opening events: only the site admin, from /admin (public signup is closed unless SIGNUP_OPEN=1).
async function createEvent({ name, phone, eventTitle, passwordHash, status, managed, tier, features, tempPw }) {
  const existing = await pool.query(`SELECT 1 FROM event_owners WHERE ${PHONE_SQL} = $1`, [phone]);
  if (existing.rows.length) return { error: 'phone_taken' };
  let slug;
  for (let i = 0; i < 8; i++) {
    const candidate = `${slugify(eventTitle || name)}-${crypto.randomBytes(6).toString('hex')}`;
    if (RESERVED_SLUGS.has(candidate)) continue;
    const taken = await pool.query('SELECT 1 FROM event_owners WHERE slug = $1', [candidate]);
    if (!taken.rows.length) { slug = candidate; break; }
  }
  if (!slug) return { error: 'slug_generation_failed' };
  try {
    await pool.query(
      'INSERT INTO event_owners (slug, name, phone, password_hash, status, managed, tier, features, must_change_pw) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)',
      [slug, name, phone, passwordHash, status, !!managed, tier || '', (features || []).join(','), !!tempPw]
    );
  } catch (e) {
    // two requests at once (double click): the phone is UNIQUE, the second one lands here
    if (e && e.code === '23505') return { error: 'phone_taken' };
    throw e;
  }
  await pool.query(
    `INSERT INTO event_state (slug, data) VALUES ($1, $2) ON CONFLICT (slug) DO NOTHING`,
    [slug, { ev: { hosts: eventTitle || name }, guests: [], budget: [], tables: [], seatOf: {}, designReqs: [], photos: [], tid: 0, bid: 1, cart: [], tier: tier || 'm' }]
  );
  sessionVer.set(slug, 0);
  eventStatus.set(slug, status);
  eventFeatures.set(slug, new Set(features || []));
  if (tempPw) mustChangePw.add(slug);
  tierCache.set(slug, tier || '');
  if (managed) managedSet.add(slug);
  notifyNewEvent({ eventTitle: eventTitle || name, byAdmin: !!managed, tier: tier || '' });
  return { slug };
}
// A short alert to the site admin's phone through ntfy (free app) when an event is opened.
// Set NTFY_TOPIC on the server to turn it on. No guest or owner contact details go out, only the event name and package.
const ntfyTopic = () => { const t = String(process.env.NTFY_TOPIC || '').trim(); return /^[A-Za-z0-9_-]{1,64}$/.test(t) && typeof fetch === 'function' ? t : ''; };
function notifyAdmin(title, body, tag) {
  const topic = ntfyTopic(); if (!topic) return;
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 8000);
  // ntfy reads non-ASCII titles only in RFC 2047 form
  fetch('https://ntfy.sh/' + topic, { method: 'POST', body, headers: { Title: '=?UTF-8?B?' + Buffer.from(title).toString('base64') + '?=', Tags: tag || 'bell' }, signal: ctrl.signal })
    .catch((e) => console.error('ntfy alert failed', e && e.message))
    .finally(() => clearTimeout(t));
}
function notifyNewEvent({ eventTitle, byAdmin, tier }) {
  if (!ntfyTopic()) return;
  const pkg = { s: 'עד 200', m: 'עד 400', l: 'עד 600', x: '600+' }[tier] || '';
  const body = `${byAdmin ? 'נפתח אירוע חדש מ-/admin' : 'נרשם אירוע חדש באתר (מחכה לאישור שלך)'}: ${String(eventTitle || '').slice(0, 80)}${pkg ? ' · חבילה ' + pkg : ''}`;
  notifyAdmin('VANUE: אירוע חדש', body, 'tada'); // a Hebrew title sent as-is made every alert fail before it left the server
}
// a temporary password that is easy to type from a WhatsApp message (no 0/O, 1/l/I)
function tempPassword() {
  const A = 'abcdefghjkmnpqrstuvwxyz23456789';
  let p = ''; const b = crypto.randomBytes(10);
  for (let i = 0; i < 10; i++) p += A[b[i] % A.length];
  return p;
}
app.post('/api/admin/create-event', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const b = req.body || {};
  const name = str(b.name, 80).trim();
  const eventTitle = str(b.eventTitle, 80).trim();
  const phone = normPhoneIL(b.phone);
  const tier = String(b.tier || '');
  const features = Array.isArray(b.features) ? [...new Set(b.features.filter((f) => PAID_FEATURES.includes(f)))] : [];
  if (!name) return res.status(400).json({ error: 'name_required' });
  if (!/^0\d{8,9}$/.test(phone || '')) return res.status(400).json({ error: 'bad_phone' });
  if (!TIER_CAPS[tier]) return res.status(400).json({ error: 'bad_tier' });
  try {
    const password = tempPassword();
    const r = await createEvent({ name, phone, eventTitle, passwordHash: hashPassword(password), status: 'approved', managed: true, tier, features, tempPw: true });
    if (r.error) return res.status(r.error === 'phone_taken' ? 409 : 500).json({ error: r.error });
    const base = siteUrl(req);
    // the password is shown to the admin once, here; only its hash is kept
    res.json({ ok: true, slug: r.slug, phone, password, loginUrl: base + '/login', eventUrl: base + '/e/' + encodeURIComponent(r.slug) + '/' });
  } catch (err) {
    console.error('POST /api/admin/create-event error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
// turn package enforcement on or off for one event (older events are open until this is on)
app.post('/api/admin/events/:slug/managed', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const on = (req.body || {}).on === true;
  try {
    const { rowCount } = await pool.query('UPDATE event_owners SET managed = $2 WHERE slug = $1', [req.params.slug, on]);
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    if (on) managedSet.add(req.params.slug); else managedSet.delete(req.params.slug);
    res.json({ ok: true, managed: on, cap: guestCap(req.params.slug) });
  } catch (err) {
    console.error('POST /api/admin/managed error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.post('/api/signup', async (req, res) => {
  if (!signupOpen()) return res.status(403).json({ error: 'signup_closed' });
  if (!isSiteAdminCookie(req) && rateLimited('signup:' + req.ip, 10, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const name = str((req.body || {}).name, 80).trim();
    const eventTitle = str((req.body || {}).eventTitle, 80).trim();
    const password = (req.body || {}).password;
    const phone = normPhoneIL((req.body || {}).phone);
    if (!name || !phone || typeof password !== 'string' || password.length < 8) {
      return res.status(400).json({ error: 'missing_or_weak_fields' });
    }
    if (!/^0\d{8,9}$/.test(phone)) return res.status(400).json({ error: 'bad_phone' });
    const r = await createEvent({ name, phone, eventTitle, passwordHash: hashPassword(password), status: 'pending' });
    if (r.error) return res.status(r.error === 'phone_taken' ? 409 : 500).json({ error: r.error });
    const slug = r.slug;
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
    if (tooManyFails(key) || rateLimited('login:' + req.ip, 40, 15 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
    const { rows } = await pool.query(
      `SELECT slug, password_hash FROM event_owners WHERE ${PHONE_SQL} = $1`,
      [phone]
    );
    // an unknown phone takes as long as a wrong password, so timing doesn't tell which phones have accounts
    const pwOk = checkPassword(password, rows.length ? rows[0].password_hash : DUMMY_HASH);
    if (!rows.length || !pwOk) {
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

// --- API: owner deletes the whole event (event, guests, photos, account) ---
app.post('/api/event/:slug/delete', smallJson, async (req, res) => {
  const slug = req.params.slug;
  if (!isOwner(req, slug)) return res.status(401).json({ error: 'not_authenticated' });
  const password = (req.body || {}).password;
  if (typeof password !== 'string' || !password) return res.status(400).json({ error: 'missing_fields' });
  const key = 'del|' + slug;
  if (tooManyFails(key) || rateLimited('del:' + req.ip, 20, 15 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  let client;
  try {
    client = await pool.connect();
    const { rows } = await client.query('SELECT password_hash FROM event_owners WHERE slug = $1', [slug]);
    if (!rows.length) return res.status(401).json({ error: 'not_authenticated' });
    if (!checkPassword(password, rows[0].password_hash)) { noteFail(key); return res.status(403).json({ error: 'wrong_password' }); }
    await client.query('BEGIN');
    const r2ids = await r2IdsOf(client, slug);
    await client.query('DELETE FROM event_photos WHERE slug = $1', [slug]);
    await client.query('DELETE FROM event_state WHERE slug = $1', [slug]);
    await client.query('DELETE FROM event_owners WHERE slug = $1', [slug]);
    await client.query('INSERT INTO deleted_slugs (slug) VALUES ($1) ON CONFLICT (slug) DO UPDATE SET deleted_at = now()', [slug]);
    await client.query('COMMIT');
    sessionVer.delete(slug); // any old session cookie for this event stops working, also after a restart
    eventStatus.delete(slug); termsOkSet.delete(slug);
    r2DeleteMany(slug, r2ids); r2Used.at = 0;
    clearSessionCookie(res);
    console.log('event deleted by owner', slug);
    res.json({ ok: true });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/event/delete error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
  }
});

// --- API: the event owner changes the password (required after the temporary one from the site admin) ---
// Only the owner: a session the site admin opened from /admin can't change it. The site admin's own
// access to the event does not depend on this password, so it keeps working after the change.
app.post('/api/change-password', smallJson, async (req, res) => {
  const slug = currentSlug(req);
  if (!slug || slug === 'demo') return res.status(401).json({ error: 'not_authenticated' });
  if (isSiteAdminCookie(req)) return res.status(403).json({ error: 'admin_session' });
  if (!req.is('application/json')) return res.status(400).json({ error: 'bad_request' });
  const { current, password } = req.body || {};
  if (typeof current !== 'string' || !current) return res.status(400).json({ error: 'missing_fields' });
  if (typeof password !== 'string' || password.length < 8 || password.length > 200) return res.status(400).json({ error: 'weak_password' });
  if (password === current) return res.status(400).json({ error: 'same_password' });
  const key = 'chpw|' + slug;
  if (tooManyFails(key) || rateLimited('chpw:' + req.ip, 20, 15 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const { rows } = await pool.query('SELECT password_hash FROM event_owners WHERE slug = $1', [slug]);
    if (!rows.length) return res.status(401).json({ error: 'not_authenticated' });
    if (!checkPassword(current, rows[0].password_hash)) { noteFail(key); return res.status(403).json({ error: 'wrong_password' }); }
    // every older session (e.g. one opened with the temporary password) stops working; this device stays logged in
    const up = await pool.query('UPDATE event_owners SET password_hash = $2, must_change_pw = false, session_ver = session_ver + 1 WHERE slug = $1 RETURNING session_ver', [slug, hashPassword(password)]);
    if (up.rows.length) sessionVer.set(slug, up.rows[0].session_ver);
    mustChangePw.delete(slug);
    setSessionCookie(req, res, slug);
    res.json({ ok: true });
  } catch (err) {
    console.error('POST /api/change-password error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/logout', (req, res) => {
  // logs out this device only (the check-in tablet or a partner's phone stay logged in); a password reset logs out all
  clearSessionCookie(res);
  res.json({ ok: true });
});

// logs out every device of this event (a lost phone, a shared computer): their sessions stop working at once
app.post('/api/logout-all', smallJson, async (req, res) => {
  const slug = currentSlug(req);
  if (!slug || slug === 'demo') return res.status(401).json({ error: 'not_authenticated' });
  if (isSiteAdminCookie(req)) return res.status(403).json({ error: 'admin_session' });
  if (req.get('x-owner-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  try {
    const { rows } = await pool.query('UPDATE event_owners SET session_ver = session_ver + 1 WHERE slug = $1 RETURNING session_ver', [slug]);
    if (rows.length) sessionVer.set(slug, rows[0].session_ver);
    clearSessionCookie(res);
    res.json({ ok: true });
  } catch (err) {
    console.error('POST /api/logout-all error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.get('/api/me', async (req, res) => {
  const slug = currentSlug(req);
  if (!slug) return res.status(401).json({ error: 'not_authenticated' });
  try {
    const { rows } = await pool.query('SELECT slug, name, status, terms_ver FROM event_owners WHERE slug = $1', [
      slug,
    ]);
    if (!rows.length) return res.status(401).json({ error: 'not_authenticated' });
    res.json({ slug: rows[0].slug, name: rows[0].name, status: rows[0].status, termsOk: rows[0].terms_ver === TERMS_VERSION, mustChangePw: mustChangePw.has(slug), adminView: isSiteAdminCookie(req), features: featureList(slug), paywall: enforced(slug), enforced: enforced(slug), tier: ownerTier(slug), cap: guestCap(slug) });
  } catch (err) {
    console.error('GET /api/me error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// --- API: the event owner accepts the terms (stored with time and version as proof) ---
// Only the owner can accept: a session that site admin opened from /admin can't accept for the customer.
app.post('/api/accept-terms', smallJson, async (req, res) => {
  const slug = currentSlug(req);
  if (!slug || slug === 'demo') return res.status(401).json({ error: 'not_authenticated' });
  if (!req.is('application/json') || !req.body || req.body.accept !== true) return res.status(400).json({ error: 'bad_request' });
  if (isSiteAdminCookie(req)) return res.status(403).json({ error: 'admin_session' });
  try {
    const { rowCount } = await pool.query('UPDATE event_owners SET terms_at = now(), terms_ver = $2 WHERE slug = $1', [slug, TERMS_VERSION]);
    if (!rowCount) return res.status(401).json({ error: 'not_authenticated' });
    termsOkSet.add(slug);
    res.json({ ok: true });
  } catch (err) {
    console.error('POST /api/accept-terms error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// --- API: in-site help bot (owners with an active event only) ---
const { answerHelp } = require('./help-kb');
app.post('/api/help', smallJson, async (req, res) => {
  const slug = currentSlug(req);
  if (!slug || slug === 'demo') return res.status(401).json({ error: 'not_authenticated' });
  { const ob = ownerBlocked(req, slug); if (ob) return res.status(403).json(ob); }
  if (rateLimited('help:' + slug, 60, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const own = await pool.query('SELECT 1 FROM event_owners WHERE slug = $1', [slug]);
    if (!own.rows.length) return res.status(401).json({ error: 'not_authenticated' });
    const st = await pool.query('SELECT data FROM event_state WHERE slug = $1', [slug]);
    const date = st.rows.length && st.rows[0].data && st.rows[0].data.ev ? String(st.rows[0].data.ev.date || '') : null;
    if (date === null) return res.status(403).json({ error: 'no_active_event' });
    // active = no date yet, or the event was at most 60 days ago (gallery and thanks come after it)
    const cutoff = new Date(Date.now() - 60 * 86400000).toISOString().slice(0, 10);
    if (/^\d{4}-\d{2}-\d{2}$/.test(date) && date < cutoff) return res.status(403).json({ error: 'no_active_event' });
    const body = req.body || {};
    const q = typeof body.q === 'string' ? body.q.slice(0, 300) : '';
    const id = typeof body.id === 'string' ? body.id.slice(0, 40) : '';
    res.json(answerHelp({ q, id }));
  } catch (err) {
    console.error('POST /api/help error', err);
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
// Arabic-Indic digits to ASCII
const asciiDigits = (p) => String(p || '').replace(/[\u0660-\u0669]/g, (c) => c.charCodeAt(0) - 0x660).replace(/[\u06F0-\u06F9]/g, (c) => c.charCodeAt(0) - 0x6F0);
// One key per phone: Israeli numbers as 05x..., numbers abroad (+ or 00, not 972) as +<digits>.
function phoneKey(p) {
  const raw = asciiDigits(p).trim();
  let d = raw.replace(/\D/g, '');
  // a number abroad starts with + or 00, also written as "(+44) ..."
  if (/^\(?\s*(\+|00)/.test(raw)) { if (d.startsWith('00')) d = d.slice(2); if (!d.startsWith('972')) return d ? '+' + d : ''; }
  return normPhone(d);
}
const phoneValid = (k) => /^0\d{8,9}$/.test(k) || /^\+\d{8,15}$/.test(k);
function normPhone(p) {
  p = String(p || '').replace(/\D/g, '');
  if (p.startsWith('00')) p = p.slice(2);
  if (p.startsWith('972')) p = p.slice(3);
  p = p.replace(/^0+/, '');
  return p ? '0' + p : '';
}
// Cut to length without leaving half an emoji (the database refuses a broken one).
function str(v, max) {
  return v == null ? '' : String(v).slice(0, max).replace(/[\uD800-\uDBFF]$/, '');
}
// --- Paid add-ons. While PAYWALL is off (now) every event has every feature.
// Once paid plans exist, set PAYWALL=1 on Render; each event then gets only the add-ons
// the site admin turned on for it at /admin. Checked here on the server, so no link,
// button or direct API call can reach a locked feature.
const PAID_FEATURES = ['seat', 'gallery', 'checkin', 'thanks'];
// part of every package now (his call Dec 14): seating and table numbers
const INCLUDED_FEATURES = new Set(['seat']);
const eventFeatures = new Map();
function parseFeatures(t) { return new Set(String(t || '').split(',').filter((f) => PAID_FEATURES.includes(f))); }
const paywallOn = () => process.env.PAYWALL === '1';
const managedSet = new Set();
// Enforced = PAYWALL=1 for everyone, or an event the site admin opened with a package.
const enforced = (slug) => paywallOn() || managedSet.has(slug);
const signupOpen = () => process.env.SIGNUP_OPEN === '1';
function hasFeature(slug, f) { return INCLUDED_FEATURES.has(f) || !enforced(slug) || (eventFeatures.get(slug) || new Set()).has(f); }
function featureList(slug) { return PAID_FEATURES.filter((f) => hasFeature(slug, f)); }
// Package = how many invitations (guest rows) the event may hold. Enforced here, never by the browser.
const TIER_CAPS = { s: 200, m: 400, l: 600, x: 1200 };
const tierCache = new Map();
const mustChangePw = new Set(); // slugs still on the temporary password the site admin gave
const termsOkSet = new Set(); // owners who accepted the current TERMS_VERSION
// The owner must accept the current terms before the dashboard works. Checked on the server, not only
// in the page's window. Site admin entering from /admin is not the owner and isn't blocked.
function termsBlocked(req, slug) {
  return isOwner(req, slug) && !termsOkSet.has(slug) && !isSiteAdminCookie(req);
}
const TERMS_REFUSAL = { error: 'terms_required' };
// what stops the owner's dashboard now: the temporary password from the site admin, then the terms
function ownerBlocked(req, slug) {
  if (!isOwner(req, slug) || isSiteAdminCookie(req)) return null;
  if (mustChangePw.has(slug)) return { error: 'must_change_password' };
  return termsOkSet.has(slug) ? null : TERMS_REFUSAL;
}
const ownerTier = (slug) => tierCache.get(slug) || '';
function guestCap(slug) {
  if (!enforced(slug)) return 2000;
  const t = ownerTier(slug);
  return TIER_CAPS[t] || (+process.env.UNPAID_GUEST_CAP > 0 ? +process.env.UNPAID_GUEST_CAP : 600);
}
const siteUrl = (req) => (process.env.SITE_URL || '').replace(/\/+$/, '') || 'https://' + req.get('host');
// srvUpd: when the server's copy of a guest last changed (used by mergeGuests to spot an older tab)
const guestSig = (g) => { const { srvUpd, ...rest } = g || {}; return JSON.stringify(Object.keys(rest).sort().map((k) => [k, rest[k] === undefined ? null : rest[k]])); };
function markGuestEdits(before, after, at) {
  const was = new Map((before || []).map((g) => [g.id, g]));
  for (const g of after || []) { const c = was.get(g.id); if (!c || guestSig(c) !== guestSig(g)) g.srvUpd = at; else if (c.srvUpd) g.srvUpd = c.srvUpd; }
}
function noteDeleted(current, afterGuests, at) {
  const keep = new Set((afterGuests || []).map((g) => g.id));
  const list = (current.deletedGuests || []).filter((d) => at - (+d.at || 0) < 30 * 86400000);
  for (const g of current.guests || []) if (!keep.has(g.id)) list.push({ id: g.id, token: g.token || null, at });
  return list.slice(-2000);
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
  const { id, token, name, phone, invited, status, count, msg, meals, mealNote, consent, selfAdded } = g;
  return { id, token, name, phone, invited, status, count, msg, meals, mealNote, consent, selfAdded: !!selfAdded };
}
function publicView(data, token, photos) {
  const guests = (data && data.guests) || [];
  const me = token ? guests.find((g) => g.token === token) : null;
  // guests get only what the invitation needs (no seating plan picture, no owner-only fields)
  const { hallImg, waImg, waText, stdSentAt, thanksSentAt, ...ev } = (data && data.ev) || {};
  return {
    ev,
    photos: photos || [],
    guests: me ? [publicGuest(me)] : [],
  };
}
const isPhoto = (p) => typeof p === 'string' && /^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/i.test(p);
const STATUSES = new Set(['yes', 'no', 'pending']);
const toInt = (v, lo, hi, dflt) => { const n = Math.round(+v); return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : dflt; };
// Types of guest fields are forced on every save, so a value can never smuggle HTML.
// Invitation layout (sizes, positions, hidden texts, parents' names) is set only by the owner
// through PUT /api/state; keep it to known keys and safe numbers.
const LAYOUT_KEYS = ['pre', 'names', 'type', 'parents', 'date', 'time', 'venue', 'addr', 'note'];
function num(v, a, b) { v = Number(v); return Number.isFinite(v) ? Math.min(b, Math.max(a, v)) : 0; }
function cleanLayout(ev) {
  const ts = {}, off = {}, hide = {};
  for (const k of LAYOUT_KEYS) {
    if (ev.ts && ev.ts[k] != null) ts[k] = num(ev.ts[k], 40, 200);
    const o = ev.off && ev.off[k];
    if (o && typeof o === 'object') off[k] = { x: num(o.x, -80, 80), y: num(o.y, -120, 120) };
    if (ev.hide && ev.hide[k]) hide[k] = true;
  }
  ev.ts = ts; ev.off = off; ev.hide = hide;
  const side = (p) => ({ t: String((p && p.t) || '').slice(0, 60), n: String((p && p.n) || '').slice(0, 300) });
  if (ev.parents && typeof ev.parents === 'object') ev.parents = { r: side(ev.parents.r), l: side(ev.parents.l) };
  else delete ev.parents;
  for (const k of ['typeLabel', 'timeLabel']) if (ev[k] != null) ev[k] = String(ev[k]).slice(0, 60);
}

function cleanGuest(g) {
  if (!g || typeof g !== 'object') return null;
  const out = { ...g };
  out.id = toInt(g.id, 0, 1e9, 0);
  out.invited = toInt(g.invited, 0, 99, 1);
  out.count = toInt(g.count, 0, 99, 0);
  out.reminded = toInt(g.reminded, 0, 999, 0);
  out.status = STATUSES.has(g.status) ? g.status : 'pending';
  for (const k of ['name', 'phone', 'side', 'msg', 'mealNote', 'group', 'token']) {
    if (out[k] != null) out[k] = str(out[k], k === 'msg' ? 500 : 120);
  }
  out.meals = Array.isArray(g.meals) ? g.meals.slice(0, 50).map((m) => str(m, 40)) : null;
  out.arrived = !!g.arrived;
  for (const k of ['at', 'arrivedAt', 'createdAt', 'calledAt']) if (out[k] != null) out[k] = +out[k] || null;
  for (const k of Object.keys(out)) if (typeof out[k] === 'string' && out[k].length > 500) out[k] = out[k].slice(0, 500);
  return out;
}

app.get('/api/state/:slug/version', async (req, res) => {
  if (!isOwner(req, req.params.slug)) return res.status(401).json({ error: 'not_authenticated' });
  { const ob = ownerBlocked(req, req.params.slug); if (ob) return res.status(403).json(ob); }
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
    const photos = await photoUrls(slug);
    if (isOwner(req, slug)) {
      { const ob = ownerBlocked(req, slug); if (ob) return res.status(403).json(ob); }
      return res.json({ data: { ...ownerView(rows[0].data), photos }, updatedAt: rows[0].updated_at, owner: true });
    }
    const blocked = guestBlocked(slug);
    if (blocked) return res.status(403).json({ error: 'event_inactive', status: blocked });
    res.json({ data: publicView(rows[0].data, str(req.query.g, 40), hasFeature(slug, 'gallery') ? photos : []), owner: false, features: featureList(slug) });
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
function mergeGuests(serverGuests, incomingGuests, baseMs, deleted) {
  const byIdServer = new Map((serverGuests || []).map((g) => [g.id, g]));
  // guests deleted after this tab loaded: an older tab must not bring them back
  const gone = (deleted || []).filter((d) => (+d.at || 0) > baseMs);
  const goneTok = new Set(gone.map((d) => d.token).filter(Boolean)), goneId = new Set(gone.map((d) => +d.id));
  const out = [];
  const clashes = [];
  const incomingIds = new Set();
  for (const raw of incomingGuests || []) {
    const inc = cleanGuest(raw);
    if (!inc) continue;
    incomingIds.add(inc.id);
    let cur = byIdServer.get(inc.id);
    if (cur && cur.token && inc.token && cur.token !== inc.token) {
      clashes.push(cur); // a different guest (self-RSVP) got the same id: keep both
      cur = null;
    }
    if (!cur) {
      if (inc.token ? goneTok.has(inc.token) : goneId.has(+inc.id)) continue;
      if (!inc.createdAt) inc.createdAt = Date.now();
      // the owner marks invitations sent from their own "send" buttons (and a sender link marks its own)
      inc.invSent = !!inc.invSent; inc.invSentAt = inc.invSent ? +inc.invSentAt || Date.now() : null; delete inc.wa;
      out.push(inc); continue;
    }
    // the server's copy changed after this tab loaded it (another device, a helper or the admin):
    // the tab's copy is older, so the server's details win, and the tab's answer only if it is newer
    // (+5 ms: the saved time comes back from the database rounded to the millisecond)
    const stale = baseMs > 0 && (+cur.srvUpd || 0) > baseMs + 5;
    const merged = stale ? { ...inc, ...cur } : { ...inc };
    if (!stale && (cur.at || 0) > (inc.at || 0)) {
      for (const k of RSVP_FIELDS) merged[k] = cur[k];
    }
    if (stale && (inc.at || 0) > (cur.at || 0)) {
      for (const k of RSVP_FIELDS) merged[k] = inc[k];
    }
    if (cur.token && !merged.token) merged.token = cur.token;
    // a "sent" mark or a reminder count never goes back, so an older tab can't undo it
    merged.invSent = !!cur.invSent || !!inc.invSent; merged.invSentAt = cur.invSentAt || (inc.invSent ? +inc.invSentAt || Date.now() : null);
    merged.reminded = Math.max(+cur.reminded || 0, +inc.reminded || 0);
    if (cur.wa) merged.wa = cur.wa; else delete merged.wa;
    if ((+cur.arrivedAt || 0) > (+inc.arrivedAt || 0) || (cur.arrived && !inc.arrived && !inc.arrivedAt)) {
      merged.arrived = !!cur.arrived; merged.arrivedAt = cur.arrivedAt || null;
    }
    out.push(merged);
  }
  for (const g of serverGuests || []) {
    if (!incomingIds.has(g.id) && (g.createdAt || 0) > baseMs) out.push(g);
  }
  let maxId = out.reduce((m, x) => Math.max(m, +x.id || 0), 0);
  for (const g of clashes) out.push({ ...g, id: ++maxId });
  return ensureTokens(out);
}

app.put('/api/state/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (!isOwner(req, slug)) return res.status(401).json({ error: 'not_authenticated' });
  if (mustChangePw.has(slug) && !isSiteAdminCookie(req)) return res.status(403).json({ error: 'must_change_password' });
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT data FROM event_state WHERE slug = $1 FOR UPDATE',
      [slug]
    );
    if (!rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    const body = req.body || {};
    const incoming = body.data && typeof body.data === 'object' ? body.data : {};
    const baseMs = Date.parse(body.baseUpdatedAt) || 0;
    const current = (rows[0] && rows[0].data) || {};
    // a save that leaves out a part (a broken or partial request) keeps what is stored instead of wiping it
    const merged = {
      ...current,
      ...incoming,
      guests: Array.isArray(incoming.guests) ? mergeGuests(current.guests, incoming.guests, baseMs, current.deletedGuests) : (current.guests || []),
    };
    delete merged.deletedGuests; // server-only, set below
    delete merged.photos;
    if (current.waJob) merged.waJob = current.waJob; else delete merged.waJob; // only /admin and the sender change it
    if (current.helpers) merged.helpers = current.helpers; else delete merged.helpers; // only the sender-link routes change them
    if (current.sendMode) merged.sendMode = current.sendMode; else delete merged.sendMode; // only the site admin sets it
    // After the automatic deletion of the guest list, a tab that loaded the event before it
    // must not bring the deleted guests back.
    if (current.guestsPurgedAt) {
      merged.guestsPurgedAt = current.guestsPurgedAt;
      if (baseMs < (Date.parse(current.guestsPurgedAt) || 0)) merged.guests = current.guests || [];
    }
    const cap = guestCap(slug);
    // Over the package: save all other edits, keep the guests already saved, and drop only new ones past the cap.
    let capped = false;
    if (merged.guests.length > cap && merged.guests.length > (current.guests || []).length) {
      const had = new Set((current.guests || []).map((g) => g.id));
      let room = Math.max(cap, had.size) - merged.guests.filter((g) => had.has(g.id)).length;
      merged.guests = merged.guests.filter((g) => had.has(g.id) || room-- > 0);
      capped = true;
    }
    // budget rows: numbers stay numbers, text stays short (they are drawn in the owner's and admin's page)
    merged.budget = (Array.isArray(merged.budget) ? merged.budget : []).slice(0, 300).filter((r) => r && typeof r === 'object').map((r) => ({
      id: toInt(r.id, 0, 1e9, 0), n: str(r.n, 120), cat: str(r.cat, 60), cost: Math.max(0, Math.min(1e9, +r.cost || 0)), paid: Math.max(0, Math.min(1e9, +r.paid || 0)), note: str(r.note, 300),
    }));
    if (merged.bid != null) merged.bid = toInt(merged.bid, 0, 1e9, 1);
    if (Array.isArray(merged.tables)) merged.tables = merged.tables.slice(0, 500).filter((t) => t && typeof t === 'object').map((t) => {
      const o = {};
      for (const [k, v] of Object.entries(t).slice(0, 20)) {
        if (!/^\w{1,20}$/.test(k)) continue;
        if (typeof v === 'number') { if (Number.isFinite(v)) o[k] = v; } else if (typeof v === 'boolean' || v === null) o[k] = v;
        else if (typeof v === 'string') o[k] = str(v, 60).replace(/[<>"'`]/g, '');
      }
      o.id = toInt(t.id, 0, 1e9, 0); o.cap = toInt(t.cap, 0, 500, 10);
      return o;
    });
    if (merged.seatOf && typeof merged.seatOf === 'object') { const so = {}; for (const [k, v] of Object.entries(merged.seatOf).slice(0, 5000)) { const kk = toInt(k, 0, 1e9, -1), vv = toInt(v, 0, 1e9, -1); if (kk >= 0 && vv >= 0) so[kk] = vv; } merged.seatOf = so; }
    if (enforced(slug) && ownerTier(slug)) merged.tier = ownerTier(slug);
    if (!hasFeature(slug, 'seat')) {
      for (const k of ['tables', 'seatOf', 'tid']) { if (current[k] === undefined) delete merged[k]; else merged[k] = current[k]; }
      if (merged.ev && typeof merged.ev === 'object') merged.ev.hallImg = (current.ev && current.ev.hallImg) || null;
    }
    if (!hasFeature(slug, 'checkin')) {
      const was = new Map((current.guests || []).map((g) => [g.id, g]));
      for (const g of merged.guests) { const c = was.get(g.id); g.arrived = !!(c && c.arrived); g.arrivedAt = (c && c.arrivedAt) || null; }
    }
    if (merged.ev && typeof merged.ev === 'object') {
      for (const k of ['customImg', 'waImg', 'hallImg', 'ogImg']) {
        if (merged.ev[k] && !isPhoto(merged.ev[k])) merged.ev[k] = '';
      }
      // every answer rewrites the whole event, so one new picture over ~1.8 MB is refused (the page shrinks pictures first)
      const curEv0 = current.ev || {};
      if (['customImg', 'waImg', 'hallImg'].some((k) => merged.ev[k] && merged.ev[k] !== curEv0[k] && merged.ev[k].length > EVENT_IMG_MAX)) {
        await client.query('ROLLBACK'); return res.status(413).json({ error: 'image_too_big' });
      }
      for (const k of Object.keys(merged.ev)) {
        if (typeof merged.ev[k] === 'string' && !/Img$/.test(k)) merged.ev[k] = merged.ev[k].slice(0, 2000);
      }
      delete merged.ev.ogImg; delete merged.ev.ogKey; // old browser-drawn previews; the server draws them now
      // when the event date was last changed (server clock, never from the browser): a date typed by
      // mistake in the past (wrong year) must not get the guest list deleted right away (see purgeOldGuests)
      const curEv = current.ev || {};
      if (String(merged.ev.date || '') === String(curEv.date || '')) {
        if (curEv.dateSetAt) merged.ev.dateSetAt = curEv.dateSetAt; else delete merged.ev.dateSetAt;
      } else merged.ev.dateSetAt = Date.now();
      cleanLayout(merged.ev);
    }
    const saveAt = Date.now();
    markGuestEdits(current.guests, merged.guests, saveAt);
    merged.deletedGuests = noteDeleted(current, merged.guests, saveAt);
    const up = await client.query(
      'UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1 RETURNING updated_at',
      [slug, merged, saveAt]
    );
    await client.query('COMMIT');
    res.json({ ok: true, data: ownerView(merged), updatedAt: up.rows[0].updated_at, ...(capped ? { capped: cap } : {}) });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('PUT /api/state error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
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
  if (guestBlocked(slug)) return res.status(403).json({ error: 'event_inactive', status: guestBlocked(slug) });
  if (rateLimited('rsvp:' + slug + ':' + req.ip, 120, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  if (!b.token) {
    // the general link: a hidden field people never see; a bot that fills it gets a normal-looking answer and nothing is saved
    if (str(b.website, 200).trim()) { console.log('rsvp honeypot hit', slug); return res.json({ ok: true, count: 0 }); }
    // generous enough for a family on one Wi-Fi, low enough to stop someone filling the list with fake answers
    if (rateLimited('rsvpgen:' + slug + ':' + req.ip, 30, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  }
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    if (!rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    const data = rows[0].data;
    data.guests = data.guests || [];
    const token = str(b.token, 40);
    const phoneRaw = str(b.phone, 25).trim();
    const pk = phoneKey(phoneRaw);
    const phone = phoneValid(pk) ? pk : '';
    let g = token ? data.guests.find((x) => x.token === token) : null;
    let matchedByPhone = false;
    // The general link needs a valid phone number, so one person can't answer twice.
    if (!token && !phone) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'phone_required' }); }
    if (!g && !token && phone) {
      const np = phone;
      g = data.guests.find((x) => phoneKey(x.phone) === np && !(x.at && x.status !== 'pending'))
        || data.guests.find((x) => phoneKey(x.phone) === np);
      // A phone number alone must not rename a guest, reveal their link, or overwrite an answer they gave.
      matchedByPhone = !!g;
      if (g && g.at && g.status !== 'pending') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'already_answered' }); }
    }
    const today = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Jerusalem' });
    if (data.ev && /^\d{4}-\d{2}-\d{2}$/.test(data.ev.date || '') && data.ev.date < today) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'event_passed' }); }
    if (data.ev && /^\d{4}-\d{2}-\d{2}$/.test(data.ev.deadline || '') && data.ev.deadline < today) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'deadline_passed' }); }
    if (!g && token) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'guest_not_found' }); }
    const cleanName = str(b.name, 80).replace(/[\r\n\t,]+/g, ' ').trim();
    if (!g && !cleanName) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'name_required' }); }
    if (!g && (data.guests.length >= Math.min(2000, guestCap(slug)) || data.guests.filter((x) => x.selfAdded).length >= 500)) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'event_full' }); }
    if (!g && rateLimited('rsvpnew:' + slug, 600, 60 * 60 * 1000)) { await client.query('ROLLBACK'); return res.status(429).json({ error: 'too_many_attempts' }); }
    if (!g) {
      const maxId = data.guests.reduce((m, x) => Math.max(m, +x.id || 0), 0);
      g = { id: maxId + 1, name: '', phone: '', side: '', invited: 1, status: 'pending', count: 0,
            reminded: 0, token: newToken(), createdAt: Date.now(), selfAdded: true };
      data.guests.push(g);
    }
    const name = matchedByPhone ? '' : cleanName;
    const meals = Array.isArray(b.meals) ? b.meals.slice(0, 30).map((m) => str(m, 40)) : null;
    let count = status === 'yes' ? Math.max(1, Math.round(+b.count || 1)) : 0;
    // The guest decides how many are coming; the owner doesn't set a cap per invitation.
    count = Math.max(0, Math.min(30, count));
    const mealsKept = meals && status === 'yes' ? meals.slice(0, Math.max(1, count)) : null;
    Object.assign(g, {
      name: name || g.name || '',
      phone: matchedByPhone ? g.phone : phone || g.phone,
      msg: str(b.msg, 500),
      meals: mealsKept,
      mealNote: status === 'yes' ? str(b.mealNote, 200) : '',
      status,
      count,
      consent: true,
      at: Date.now(),
    });
    if (g.selfAdded && status === 'yes') g.invited = Math.max(g.invited || 1, count);
    const rsvpAt = Date.now(); g.srvUpd = rsvpAt;
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [slug, data, rsvpAt]);
    await client.query('COMMIT');
    // A shared-link answer that matched a listed guest by phone gets no token or details
    // back, so knowing someone's phone number doesn't reveal their name or personal link.
    res.json(matchedByPhone ? { ok: true, count } : { ok: true, guest: publicGuest(g) });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/rsvp error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
  }
});

const dbSize = { b: 0, at: 0 }; // keeps the free 500 MB database from filling up with photos
const r2Used = { b: 0, at: 0 }; // photos in R2, counted from the database rows
// Gallery upload (guests and owner). Images only, one at a time.
// --- Sender links ("helpers"): the owner opens a personal link for someone who helps send
// invitations (e.g. the groom's mother). The link only adds a guest (name + phone) and gives
// back a WhatsApp link with that guest's personal invitation. It never shows the guest list
// or any answer. Helpers are stored in data.helpers and changed only through these routes.
const HELPER_MAX = 30; // active links per event
const HELPER_TOTAL_MAX = 300; // all links ever made for one event, cancelled ones included (keeps the record small)
const HELPER_GUESTS_MAX = 500; // guests one link may add
const TYPE_LABEL = { wedding: 'חתונה', bar: 'בר מצווה', bat: 'בת מצווה', brit: 'ברית', zeved: 'בריתה', henna: 'חינה', engage: 'אירוסין', birthday: 'יום הולדת', corporate: 'אירוע חברה', house: 'חנוכת בית' };
const helperToken = () => crypto.randomBytes(18).toString('base64url');
// Send mode, set by the site admin per event: 'manual' (the owner and helpers send from their own
// WhatsApp) or 'admin' (they only add guests, and the site admin sends when he and the customer agree).
// In 'admin' mode the owner's and helpers' views get no personal guest links, so they can't send.
const sendModeOf = (data) => { const m = (data && data.sendMode) || {}; return { mode: m.mode === 'admin' ? 'admin' : 'manual' }; };
const noTokens = (guests) => (guests || []).map(({ token, ...g }) => g);
// what the owner's page gets: never the server's own list of deleted guests, and no guest links in admin mode
function ownerView(data) {
  const { deletedGuests, ...rest } = data || {};
  if (sendModeOf(rest).mode !== 'admin') return rest;
  return { ...rest, guests: noTokens(rest.guests) };
}
function helperByToken(data, token) {
  if (typeof token !== 'string' || !/^[\w-]{20,40}$/.test(token)) return null;
  const tb = Buffer.from(token);
  return ((data && data.helpers) || []).find((h) => !h.revokedAt && h.token && h.token.length === token.length && crypto.timingSafeEqual(Buffer.from(h.token), tb)) || null;
}
const ownerHelpers = (data) => ((data && data.helpers) || []).filter((h) => !h.revokedAt).map(({ id, label, token, createdAt }) => ({ id, label, token, createdAt }));
// the same invitation text the owner's own "send" button writes
function inviteText(ev, g, link) {
  if (ev.waText && String(ev.waText).trim()) {
    const t = String(ev.waText).replace(/\{שם\}/g, g.name);
    return t.includes('{קישור}') ? t.split('{קישור}').join(link) : t + '\n' + link;
  }
  const date = /^\d{4}-\d{2}-\d{2}$/.test(ev.date || '') ? new Date(ev.date + 'T12:00:00Z').toLocaleDateString('he-IL', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }) : '';
  const lines = [`היי ${g.name} 👋`, '', String(ev.pre || '').trim(), `${ev.typeLabel || TYPE_LABEL[ev.type] || ''} של ${ev.hosts || ''}`, date];
  if (ev.time) { const tl = ev.timeLabel == null ? 'קבלת פנים' : ev.timeLabel; lines.push((tl ? tl + ' ' : '') + ev.time); }
  if (ev.type === 'wedding' && /^\d{1,2}:\d{2}$/.test(ev.chuppah || '')) lines.push('חופה וקידושים ' + ev.chuppah);
  if (ev.venue) lines.push(ev.venue + (ev.address ? ', ' + ev.address : ''));
  if (ev.note) lines.push(ev.note);
  lines.push('', 'לאישור הגעה:', link);
  return lines.filter(Boolean).join('\n');
}
function remindText(ev, g, link) {
  const date = /^\d{4}-\d{2}-\d{2}$/.test(ev.date || '') ? new Date(ev.date + 'T12:00:00Z').toLocaleDateString('he-IL', { day: 'numeric', month: 'long', timeZone: 'UTC' }) : '';
  return `היי ${g.name} 👋\nרק מזכירים: ${ev.typeLabel || TYPE_LABEL[ev.type] || 'האירוע'} של ${ev.hosts || ''}${date ? ' ב' + date : ''}.\nנשמח לדעת אם תגיעו, בלחיצה כאן: ${link}`;
}
function ownerOnly(req, res, slug) {
  if (!isOwner(req, slug)) { res.status(401).json({ error: 'not_authenticated' }); return false; }
  { const ob = ownerBlocked(req, slug); if (ob) { res.status(403).json(ob); return false; } }
  if (req.get('x-owner-action') !== '1') { res.status(403).json({ error: 'forbidden' }); return false; }
  return true;
}
async function editHelpers(slug, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    if (!rows.length) { await client.query('ROLLBACK'); return { error: 'not_found' }; }
    const data = rows[0].data || {};
    data.helpers = Array.isArray(data.helpers) ? data.helpers : [];
    const r = fn(data);
    if (r && r.error) { await client.query('ROLLBACK'); return r; }
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [slug, data, Date.now()]);
    await client.query('COMMIT');
    return { helpers: ownerHelpers(data) };
  } catch (err) { await client.query('ROLLBACK').catch(() => {}); throw err; } finally { client.release(); }
}
app.post('/api/helpers/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (!ownerOnly(req, res, slug)) return;
  const label = str((req.body || {}).label, 40).replace(/[<>"'`]/g, '').trim();
  if (!label) return res.status(400).json({ error: 'label_required' });
  try {
    const r = await editHelpers(slug, (data) => {
      if (data.helpers.filter((h) => !h.revokedAt).length >= HELPER_MAX || data.helpers.length >= HELPER_TOTAL_MAX) return { error: 'too_many' };
      const id = data.helpers.reduce((m, h) => Math.max(m, +h.id || 0), 0) + 1;
      data.helpers.push({ id, label, token: helperToken(), createdAt: Date.now() });
    });
    if (r.error) return res.status(r.error === 'not_found' ? 404 : 409).json(r);
    res.json(r);
  } catch (err) { console.error('POST /api/helpers error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/helpers/:slug/:id/revoke', async (req, res) => {
  const slug = req.params.slug, id = toInt(req.params.id, 0, 1e6, 0);
  if (!ownerOnly(req, res, slug)) return;
  try {
    const r = await editHelpers(slug, (data) => {
      const h = data.helpers.find((x) => +x.id === id && !x.revokedAt);
      if (!h) return { error: 'not_found' };
      h.revokedAt = Date.now(); delete h.token; // the link stops working at once and can't come back
    });
    if (r.error) return res.status(404).json(r);
    res.json(r);
  } catch (err) { console.error('POST /api/helpers/revoke error', err); res.status(500).json({ error: 'server_error' }); }
});
// the helper's page: only the event's title, never the list
app.get('/api/helper/:slug', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const slug = req.params.slug;
  if (rateLimited('helperget:' + req.ip, 120, 10 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const { rows } = await pool.query('SELECT data FROM event_state WHERE slug = $1', [slug]);
    const h = rows.length && helperByToken(rows[0].data, req.query.h);
    if (!h) return res.status(403).json({ error: 'bad_link' });
    const blocked = guestBlocked(slug);
    if (blocked) return res.status(403).json({ error: 'event_inactive', status: blocked });
    const ev = rows[0].data.ev || {};
    const base = siteUrl(req), sm = sendModeOf(rows[0].data), manual = sm.mode === 'manual';
    // only the guests this link added, with their answer and ready WhatsApp links; nobody else's
    const guests = (rows[0].data.guests || []).filter((g) => +g.helperId === +h.id).map((g) => {
      const link = `${base}/e/${encodeURIComponent(slug)}/?g=${encodeURIComponent(g.token)}#guest`, to = waNumber(g.phone);
      return { id: g.id, name: g.name, phone: g.phone, status: STATUSES.has(g.status) ? g.status : 'pending', count: g.status === 'yes' ? +g.count || 0 : 0, reminded: +g.reminded || 0,
        inv: manual && to ? `https://wa.me/${to}?text=${encodeURIComponent(inviteText(ev, g, link))}` : '', rem: manual && to ? `https://wa.me/${to}?text=${encodeURIComponent(remindText(ev, g, link))}` : '' };
    }).reverse();
    res.json({ label: h.label, title: `${ev.typeLabel || TYPE_LABEL[ev.type] || 'האירוע'} של ${ev.hosts || ''}`.trim(), guests, sendMode: sm });
  } catch (err) { console.error('GET /api/helper error', err); res.status(500).json({ error: 'server_error' }); }
});
// the helper adds one guest; the answer is only the WhatsApp link for that guest
app.post('/api/helper/:slug/guest', async (req, res) => {
  const slug = req.params.slug, b = req.body || {};
  if (rateLimited('helperadd:' + req.ip, 300, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  const name = str(b.name, 80).replace(/[<>]/g, '').trim();
  const phone = str(b.phone, 30).trim();
  const to = waNumber(phone);
  if (!name) return res.status(400).json({ error: 'name_required' });
  if (!to) return res.status(400).json({ error: 'bad_phone' });
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    const data = rows.length ? rows[0].data || {} : null;
    const h = data && helperByToken(data, b.h);
    if (!h) { await client.query('ROLLBACK'); return res.status(403).json({ error: 'bad_link' }); }
    if (guestBlocked(slug)) { await client.query('ROLLBACK'); return res.status(403).json({ error: 'event_inactive' }); }
    if (rateLimited('helperlink:' + slug + ':' + h.id, 200, 60 * 60 * 1000)) { await client.query('ROLLBACK'); return res.status(429).json({ error: 'too_many_attempts' }); }
    if (data.guestsPurgedAt) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'event_over' }); }
    data.guests = Array.isArray(data.guests) ? data.guests : [];
    const key = phoneKey(phone);
    // a number already on the list is not added twice, and its personal link is not handed out
    const dup = data.guests.find((g) => g.phone && phoneKey(g.phone) === key);
    if (dup) { await client.query('ROLLBACK'); return res.status(409).json({ error: +dup.helperId === +h.id ? 'already_yours' : 'already_on_list' }); }
    if (data.guests.length >= Math.min(2000, guestCap(slug)) || data.guests.filter((g) => +g.helperId === +h.id).length >= HELPER_GUESTS_MAX) {
      await client.query('ROLLBACK'); return res.status(409).json({ error: 'event_full' });
    }
    const maxId = data.guests.reduce((m, x) => Math.max(m, +x.id || 0), 0);
    const now = Date.now();
    const g = { id: maxId + 1, name, phone, side: '', group: h.label, invited: 1, status: 'pending', count: 0, reminded: 0,
      token: newToken(), createdAt: now, srvUpd: now, helperId: h.id };
    const manual = sendModeOf(data).mode === 'manual';
    if (manual) { g.invSent = true; g.invSentAt = now; } // in admin mode the site admin sends it later
    ensureTokens([...data.guests, g]);
    data.guests.push(g);
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [slug, data, now]);
    await client.query('COMMIT');
    const link = `${siteUrl(req)}/e/${encodeURIComponent(slug)}/?g=${encodeURIComponent(g.token)}#guest`;
    if (!manual) return res.json({ ok: true, name, queued: true });
    res.json({ ok: true, name, wa: `https://wa.me/${to}?text=${encodeURIComponent(inviteText(data.ev || {}, g, link))}` });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/helper/guest error', err);
    res.status(500).json({ error: 'server_error' });
  } finally { if (client) client.release(); }
});
// the helper pressed "reminder" for one of their own guests: only counts it (the WhatsApp link is on their list)
app.post('/api/helper/:slug/remind', async (req, res) => {
  const slug = req.params.slug, b = req.body || {}, id = toInt(b.id, 0, 1e9, 0);
  if (rateLimited('helperrem:' + req.ip, 300, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    const data = rows.length ? rows[0].data || {} : null;
    const h = data && helperByToken(data, b.h);
    if (!h) { await client.query('ROLLBACK'); return res.status(403).json({ error: 'bad_link' }); }
    if (sendModeOf(data).mode !== 'manual') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'admin_sends' }); }
    const g = (data.guests || []).find((x) => +x.helperId === +h.id && +x.id === id);
    if (!g) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_yours' }); }
    g.reminded = (+g.reminded || 0) + 1;
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [slug, data, Date.now()]);
    await client.query('COMMIT');
    res.json({ ok: true, reminded: g.reminded });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/helper/remind error', err);
    res.status(500).json({ error: 'server_error' });
  } finally { if (client) client.release(); }
});
app.get('/e/:slug/send', (req, res) => {
  res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', 'Referrer-Policy': 'no-referrer' });
  res.sendFile(path.join(__dirname, 'public', 'send.html'));
});

app.post('/api/photos/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (slug === 'demo') return res.status(400).json({ error: 'demo' });
  if (guestBlocked(slug)) return res.status(403).json({ error: 'event_inactive' });
  if (!hasFeature(slug, 'gallery')) return res.status(403).json({ error: 'feature_locked' });
  const d = decodePhoto((req.body || {}).img);
  if (!d) return res.status(400).json({ error: 'invalid_image' });
  if (d.bytes.length > PHOTO_MAX_BYTES) return res.status(413).json({ error: 'image_too_big' });
  if (!looksLikeImage(d.bytes)) return res.status(400).json({ error: 'invalid_image' });
  try {
    const ex = await pool.query("SELECT data->'ev' AS ev FROM event_state WHERE slug = $1", [slug]);
    if (!ex.rows.length) return res.status(404).json({ error: 'not_found' });
    if (galleryClosed(ex.rows[0].ev)) return res.status(403).json({ error: 'gallery_closed' });
    const client = await pool.connect();
    let ins;
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['photos:' + slug]);
      const tot = await client.query(`SELECT COUNT(*)::int AS n, COALESCE(SUM(CASE WHEN octet_length(bytes) > 0 THEN octet_length(bytes)
        ELSE coalesce(substring(mime from 'r2size=(\\d+)')::bigint, 0) END),0)::bigint AS b FROM event_photos WHERE slug = $1`, [slug]);
      if (R2) {
        if (Date.now() - r2Used.at > 5 * 60 * 1000) {
          r2Used.b = +(await client.query("SELECT coalesce(sum(substring(mime from 'r2size=(\\d+)')::bigint),0)::bigint AS b FROM event_photos WHERE mime LIKE '%r2size=%'")).rows[0].b; r2Used.at = Date.now();
        }
        if (r2Used.b + d.bytes.length > R2_TOTAL_MAX_BYTES) { await client.query('ROLLBACK'); console.error('photo upload refused: R2 storage near the free 10 GB'); return res.status(409).json({ error: 'gallery_full' }); }
        if (tot.rows[0].n >= R2_EVENT_MAX_PHOTOS || +tot.rows[0].b + d.bytes.length > R2_EVENT_MAX_BYTES) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'gallery_full' }); }
        ins = await client.query("INSERT INTO event_photos (slug, mime, bytes) VALUES ($1, $2, ''::bytea) RETURNING id", [slug, d.mime + '; r2size=' + d.bytes.length]);
        r2Used.b += d.bytes.length;
      } else {
        if (Date.now() - dbSize.at > 5 * 60 * 1000) {
          dbSize.b = +(await client.query('SELECT pg_database_size(current_database())::bigint AS b')).rows[0].b; dbSize.at = Date.now();
        }
        if (dbSize.b > 420 * 1048576) { await client.query('ROLLBACK'); console.error('photo upload refused: database near the free limit'); return res.status(409).json({ error: 'gallery_full' }); }
        if (tot.rows[0].n >= 300 || +tot.rows[0].b + d.bytes.length > EVENT_PHOTOS_MAX_BYTES) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'gallery_full' }); }
        ins = await client.query('INSERT INTO event_photos (slug, mime, bytes) VALUES ($1, $2, $3) RETURNING id', [slug, d.mime, d.bytes]);
      }
      await client.query('UPDATE event_state SET updated_at = to_timestamp($2 / 1000.0) WHERE slug = $1', [slug, Date.now()]);
      await client.query('COMMIT');
    } catch (e) { try { await client.query('ROLLBACK'); } catch (_) {} throw e; } finally { client.release(); }
    if (R2) {
      try { await r2Put(r2Key(slug, ins.rows[0].id), d.bytes, d.mime); }
      catch (e) {
        // the file didn't reach R2: take the row out again so the gallery shows no broken photo
        await pool.query('DELETE FROM event_photos WHERE slug = $1 AND id = $2', [slug, ins.rows[0].id]).catch(() => {});
        r2Used.at = 0;
        console.error('R2 upload failed', e.message);
        return res.status(502).json({ error: 'upload_failed' });
      }
    }
    res.json({ ok: true, url: `/api/photos/${encodeURIComponent(slug)}/${ins.rows[0].id}` });
  } catch (err) {
    console.error('POST /api/photos error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.get('/api/photos/:slug/:id', async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) return res.status(404).end();
  if (guestBlocked(req.params.slug) && !isOwner(req, req.params.slug)) return res.status(403).end();
  try {
    const { rows } = await pool.query('SELECT mime, bytes FROM event_photos WHERE slug = $1 AND id = $2', [req.params.slug, req.params.id]);
    if (!rows.length) return res.status(404).end();
    if (r2SizeOf(rows[0].mime) !== null) {
      // a photo in R2: after the same check as above, the browser gets a link that works for 10 minutes
      if (!R2) return res.status(404).end();
      res.set({ 'Cache-Control': 'private, max-age=300', 'Referrer-Policy': 'no-referrer' });
      return res.redirect(302, r2SignedUrl(r2Key(req.params.slug, req.params.id)));
    }
    res.set({ 'Content-Type': plainMime(rows[0].mime), 'Cache-Control': 'private, max-age=86400', 'Content-Security-Policy': "default-src 'none'; sandbox" });
    res.send(rows[0].bytes);
  } catch (err) {
    console.error('GET photo error', err);
    res.status(500).end();
  }
});
// --- Download all photos of an event as one ZIP file, saved on the downloader's own device ---
// Streamed one photo at a time (photos are stored uncompressed, JPEG is already compressed), so memory
// stays small. Read only: nothing is deleted. The owner downloads from the gallery, the site admin from /admin.
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xffffffff; for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function dosTime(d) {
  const t = new Date(d || Date.now()); const y = Math.max(1980, t.getFullYear());
  return { time: (t.getHours() << 11) | (t.getMinutes() << 5) | (t.getSeconds() >> 1), date: ((y - 1980) << 9) | ((t.getMonth() + 1) << 5) | t.getDate() };
}
const PHOTO_EXT = { 'image/jpeg': 'jpg', 'image/jpg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' };
async function sendPhotosZip(req, res, slug) {
  const ids = (await pool.query('SELECT id FROM event_photos WHERE slug = $1 ORDER BY id', [slug])).rows.map((r) => r.id);
  if (!ids.length) return res.status(404).json({ error: 'no_photos' });
  const fname = 'vanue-photos-' + slug.replace(/[^\w-]/g, '').slice(0, 60) + '.zip';
  res.set({ 'Content-Type': 'application/zip', 'Content-Disposition': `attachment; filename="${fname}"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  let aborted = false; req.on('close', () => { aborted = true; }); res.on('close', () => { aborted = true; });
  // resolve also when the downloader goes away, so an aborted download doesn't wait forever for 'drain'
  const write = (b) => new Promise((ok) => {
    if (aborted || res.destroyed) return ok();
    if (res.write(b)) return ok();
    const done = () => { res.off('drain', done); res.off('close', done); ok(); };
    res.once('drain', done); res.once('close', done);
  });
  const central = []; let offset = 0; let n = 0;
  for (const id of ids) {
    if (aborted) return;
    const r = (await pool.query('SELECT mime, bytes, created_at FROM event_photos WHERE slug = $1 AND id = $2', [slug, id])).rows[0];
    if (!r) continue;
    let data = r.bytes;
    if (r2SizeOf(r.mime) !== null) {
      if (!R2) continue;
      try { data = await r2Get(r2Key(slug, id)); } catch (e) { console.warn('zip: R2 photo missing', slug, id, e.message); continue; }
    }
    n++;
    const name = Buffer.from(`photo-${String(n).padStart(3, '0')}.${PHOTO_EXT[plainMime(r.mime)] || 'jpg'}`); const crc = crc32(data); const { time, date } = dosTime(r.created_at);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0, 6); lh.writeUInt16LE(0, 8);
    lh.writeUInt16LE(time, 10); lh.writeUInt16LE(date, 12); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(0, 28);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0, 8); ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(time, 12); ch.writeUInt16LE(date, 14); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20);
    ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(offset, 42);
    central.push(Buffer.concat([ch, name]));
    await write(Buffer.concat([lh, name])); await write(data);
    offset += 30 + name.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(central.length, 8); end.writeUInt16LE(central.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  if (aborted) return;
  await write(cd); res.end(end);
}
app.get('/api/event/:slug/photos.zip', async (req, res) => {
  if (!isOwner(req, req.params.slug)) return res.status(401).json({ error: 'not_authenticated' });
  { const ob = ownerBlocked(req, req.params.slug); if (ob) return res.status(403).json(ob); }
  try { await sendPhotosZip(req, res, req.params.slug); }
  catch (err) { console.error('photos zip error', err.message); if (!res.headersSent) res.status(500).json({ error: 'server_error' }); else res.destroy(); }
});
app.get('/api/admin/events/:slug/photos.zip', requireSiteAdmin, async (req, res) => {
  try { await sendPhotosZip(req, res, req.params.slug); }
  catch (err) { console.error('admin photos zip error', err.message); if (!res.headersSent) res.status(500).json({ error: 'server_error' }); else res.destroy(); }
});
app.delete('/api/photos/:slug/:id', async (req, res) => {
  if (!isOwner(req, req.params.slug)) return res.status(401).json({ error: 'not_authenticated' });
  { const ob = ownerBlocked(req, req.params.slug); if (ob) return res.status(403).json(ob); }
  if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ error: 'not_found' });
  try {
    const del = await pool.query('DELETE FROM event_photos WHERE slug = $1 AND id = $2 RETURNING mime', [req.params.slug, req.params.id]);
    if (del.rows.length && r2SizeOf(del.rows[0].mime) !== null) { r2DeleteMany(req.params.slug, [+req.params.id]); r2Used.at = 0; }
    pool.query('UPDATE event_state SET updated_at = to_timestamp($2 / 1000.0) WHERE slug = $1', [req.params.slug, Date.now()]).catch(() => {});
    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE photo error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// SPA routes: bare /, /signup, /login, and /e/<slug>/... all serve the same page,
// with the og:title/og:description swapped in per event so a WhatsApp link to an
// invitation shows a real preview card (name, date, venue) instead of a bare link.
const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const DEFAULT_OG_TITLE = 'VANUE · אישורי הגעה בווטסאפ, הזמנות דיגיטליות והושבה';
const DEFAULT_OG_DESC = 'הזמנה דיגיטלית מעוצבת שיוצאת בווטסאפ, אישורי הגעה בלחיצה, בחירת מנה וסידורי הושבה לחתונה, בר ובת מצווה וכל אירוע. בלי אפליקציה, מ-₪199 לאירוע.';
// Title and description per public page, for Google and link previews.
const PAGE_META = {
  '/terms': ['תנאי שימוש וביטול · VANUE', 'תנאי השימוש של VANUE: מה כלול בשירות, תשלום, ביטול עסקה והחזרים.'],
  '/privacy': ['מדיניות פרטיות · VANUE', 'איזה מידע VANUE שומרת על בעלי אירועים ומוזמנים, למה, לכמה זמן ואיך מבקשים לעיין בו או למחוק אותו.'],
  '/accessibility': ['הצהרת נגישות · VANUE', 'הצהרת הנגישות של VANUE: רמת הנגישות באתר, מה הותאם ואיך פונים לרכז הנגישות.'],
  '/signup': ['קבלת הצעת מחיר · VANUE', DEFAULT_OG_DESC],
  '/login': ['כניסת בעלי אירוע · VANUE', DEFAULT_OG_DESC],
  '/reset': ['סיסמה חדשה · VANUE', DEFAULT_OG_DESC],
};
const SEO_PATHS = new Set(['/', '/terms', '/privacy', '/accessibility']);
const TIER_OFFERS = [['עד 200 מוזמנים', 199], ['עד 400 מוזמנים', 349], ['עד 600 מוזמנים', 449], ['600+ מוזמנים', 649]];
function headExtra(req) {
  if (!req || !SEO_PATHS.has(req.path)) return '';
  const base = siteUrl(req);
  let out = `<link rel="canonical" href="${escapeHtml(base + req.path)}">`;
  if (req.path === '/') {
    const ld = { '@context': 'https://schema.org', '@graph': [
      { '@type': 'Organization', '@id': base + '/#org', name: 'VANUE', url: base + '/', logo: base + '/img/og.jpg',
        email: process.env.CONTACT_EMAIL || 'byvanue@gmail.com', areaServed: 'IL' },
      { '@type': 'WebSite', '@id': base + '/#site', name: 'VANUE', url: base + '/', inLanguage: 'he', publisher: { '@id': base + '/#org' } },
      { '@type': 'Service', name: 'אישורי הגעה והזמנות דיגיטליות לאירועים', serviceType: 'אישורי הגעה לאירועים',
        provider: { '@id': base + '/#org' }, areaServed: 'IL', inLanguage: 'he',
        description: DEFAULT_OG_DESC,
        offers: TIER_OFFERS.map(([n, p]) => ({ '@type': 'Offer', name: n, price: String(p), priceCurrency: 'ILS' })) },
    ] };
    out += `\n<script type="application/ld+json">${JSON.stringify(ld).replace(/</g, '\\u003c')}</script>`;
  }
  return out;
}
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function renderIndex(title, desc, req, img) {
  const t = escapeHtml(title), d = escapeHtml(desc);
  const origin = req ? `${req.protocol}://${req.get('host')}` : '';
  const url = escapeHtml(origin + (req ? req.path : '/'));
  const image = escapeHtml(origin + (img || '/img/og.jpg'));
  const extra = headExtra(req);
  return INDEX_HTML.replace(/__OG_TITLE__/g, () => t).replace(/__OG_DESC__/g, () => d)
    .replace(/__OG_URL__/g, () => url).replace(/__OG_IMAGE__/g, () => image).replace('__HEAD_EXTRA__', () => extra);
}
// Site-owner (you, as the builder of the site - not a single event's owner) admin
// panel: lists every signed-up event across the whole platform. Protected separately
// from per-event owner login, with its own password (ADMIN_USER/ADMIN_PASS).
function isSiteAdminCookie(req) {
  const c = parseCookies(req);
  const p = verify(c.vanue_admin);
  if (p && p.adm === 1) return true;
  const s = verify(c.magiim_session); // a session opened by the admin's "enter" button
  return !!(s && s.adm === 1);
}
function requireSiteAdmin(req, res, next) {
  const hdr = req.headers.authorization || '';
  const [scheme, encoded] = hdr.split(' ');
  if (scheme === 'Basic' && encoded && process.env.ADMIN_USER && process.env.ADMIN_PASS) {
    if (tooManyFails('admin|' + req.ip)) return res.status(429).send('Too many attempts');
    const dec = Buffer.from(encoded, 'base64').toString();
    const i = dec.indexOf(':');
    const h = (x) => crypto.createHash('sha256').update(String(x)).digest();
    const okU = crypto.timingSafeEqual(h(dec.slice(0, i)), h(process.env.ADMIN_USER));
    const okP = crypto.timingSafeEqual(h(dec.slice(i + 1)), h(process.env.ADMIN_PASS));
    if (i > 0 && okU && okP) {
      res.set('Cache-Control', 'no-store');
      // a short signed cookie that marks this browser as the site admin (lets him open events without the signup limit)
      if (!isSiteAdminCookie(req)) res.append('Set-Cookie', `vanue_admin=${sign({ adm: 1, exp: Date.now() + 12 * 3600e3 })}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${12 * 3600}${req.secure ? '; Secure' : ''}`);
      return next();
    }
    noteFail('admin|' + req.ip);
  }
  res.set('WWW-Authenticate', 'Basic realm="VANUE site admin"');
  res.status(401).send('Authentication required');
}
app.get('/admin', requireSiteAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
// Approve, reject, close or reopen an event. The custom header blocks cross-site forms
// (a browser resends Basic credentials on its own, so a plain form post could ride them).
app.post('/api/admin/events/:slug/status', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const slug = req.params.slug;
  const status = String((req.body || {}).status || '');
  if (!EVENT_STATUSES.has(status)) return res.status(400).json({ error: 'bad_status' });
  try {
    const { rowCount } = await pool.query('UPDATE event_owners SET status = $2 WHERE slug = $1', [slug, status]);
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    eventStatus.set(slug, status);
    res.json({ ok: true, slug, status });
  } catch (err) {
    console.error('POST /api/admin/events/status error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
// The site admin makes a one-time link (24 hours) for an owner who forgot the password,
// and sends it to them. Only a hash of the link is stored.
const resetHash = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
app.post('/api/admin/events/:slug/reset-link', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  try {
    const token = crypto.randomBytes(24).toString('base64url');
    const { rowCount } = await pool.query(
      "UPDATE event_owners SET reset_hash = $2, reset_exp = now() + interval '24 hours' WHERE slug = $1",
      [req.params.slug, resetHash(token)]
    );
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true, url: siteUrl(req) + '/reset#' + token });
  } catch (err) {
    console.error('POST /api/admin/reset-link error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.post('/api/reset-password', smallJson, async (req, res) => {
  const { token, password } = req.body || {};
  if (typeof token !== 'string' || token.length < 20 || token.length > 80) return res.status(400).json({ error: 'bad_link' });
  if (typeof password !== 'string' || password.length < 8 || password.length > 200) return res.status(400).json({ error: 'weak_password' });
  if (rateLimited('reset:' + req.ip, 20, 15 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  try {
    const { rows } = await pool.query(
      `UPDATE event_owners SET password_hash = $2, reset_hash = NULL, reset_exp = NULL, must_change_pw = false, session_ver = session_ver + 1
       WHERE reset_hash = $1 AND reset_exp > now() RETURNING slug, session_ver`,
      [resetHash(token), hashPassword(password)]
    );
    if (!rows.length) return res.status(400).json({ error: 'bad_link' });
    sessionVer.set(rows[0].slug, rows[0].session_ver);
    mustChangePw.delete(rows[0].slug);
    setSessionCookie(req, res, rows[0].slug);
    res.json({ ok: true, slug: rows[0].slug });
  } catch (err) {
    console.error('POST /api/reset-password error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.post('/api/admin/events/:slug/tier', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const t = String((req.body || {}).tier || '');
  if (t && !TIER_CAPS[t]) return res.status(400).json({ error: 'bad_tier' });
  try {
    const { rowCount } = await pool.query('UPDATE event_owners SET tier = $2 WHERE slug = $1', [req.params.slug, t]);
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    tierCache.set(req.params.slug, t);
    res.json({ ok: true, tier: t, cap: guestCap(req.params.slug) });
  } catch (err) {
    console.error('POST /api/admin/tier error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.post('/api/admin/events/:slug/features', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const list = Array.isArray((req.body || {}).features) ? req.body.features.filter((f) => PAID_FEATURES.includes(f)) : [];
  try {
    const { rowCount } = await pool.query('UPDATE event_owners SET features = $2 WHERE slug = $1', [req.params.slug, list.join(',')]);
    if (!rowCount) return res.status(404).json({ error: 'not_found' });
    eventFeatures.set(req.params.slug, new Set(list));
    res.json({ ok: true, features: list });
  } catch (err) {
    console.error('POST /api/admin/features error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
// The site admin sends the invitations and reminders for every event, from his own phone.
app.post('/api/admin/events/:slug/enter', requireSiteAdmin, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  if (!sessionVer.has(req.params.slug)) return res.status(404).json({ error: 'not_found' });
  setSessionCookie(req, res, req.params.slug, true);
  res.json({ ok: true });
});
app.get('/api/admin/events/:slug/guests', requireSiteAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT data FROM event_state WHERE slug = $1', [req.params.slug]);
    if (!rows.length) return res.status(404).json({ error: 'not_found' });
    const d = rows[0].data || {};
    const { customImg, waImg, hallImg, ogImg, ...ev } = d.ev || {};
    const guests = (d.guests || []).map((g) => ({ id: g.id, name: g.name, phone: g.phone, group: g.group || '', status: g.status,
      count: g.count, token: g.token, invSent: !!g.invSent, reminded: +g.reminded || 0, wa: g.wa ? { st: g.wa.st, err: g.wa.err || '', kind: g.wa.kind } : null }));
    res.set('Cache-Control', 'no-store');
    res.json({ ev, guests });
  } catch (err) {
    console.error('GET /api/admin/guests error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.post('/api/admin/events/:slug/sent', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const id = toInt((req.body || {}).id, 0, 1e9, -1), kind = (req.body || {}).kind;
  if (id < 0 || !['invite', 'remind'].includes(kind)) return res.status(400).json({ error: 'invalid' });
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [req.params.slug]);
    const g = rows.length && (rows[0].data.guests || []).find((x) => x.id === id);
    if (!g) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    if (kind === 'invite') { g.invSent = true; g.invSentAt = Date.now(); } else g.reminded = (+g.reminded || 0) + 1;
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [req.params.slug, rows[0].data, Date.now()]);
    await client.query('COMMIT');
    res.json({ ok: true, invSent: !!g.invSent, reminded: +g.reminded || 0 });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/admin/sent error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
  }
});
// The site admin fixes a guest's phone number in any event (empty clears it).
app.post('/api/admin/events/:slug/guests/:id/phone', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const id = toInt(req.params.id, 0, 1e9, -1);
  const raw = str((req.body || {}).phone, 25).trim();
  const pk = raw ? phoneKey(raw) : '';
  if (id < 0) return res.status(400).json({ error: 'invalid' });
  if (raw && !phoneValid(pk)) return res.status(400).json({ error: 'bad_phone' });
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [req.params.slug]);
    const g = rows.length && (rows[0].data.guests || []).find((x) => x.id === id);
    if (!g) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    g.phone = pk;
    const phAt = Date.now(); g.srvUpd = phAt;
    await client.query('UPDATE event_state SET data = $2, updated_at = to_timestamp($3 / 1000.0) WHERE slug = $1', [req.params.slug, rows[0].data, phAt]);
    await client.query('COMMIT');
    res.json({ ok: true, phone: g.phone });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/admin/guest phone error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
  }
});
// The site admin deletes a whole event for good (event, guests, photos, owner account).
// The page asks him to type the event's name, and the server checks that name again.
app.post('/api/admin/events/:slug/delete', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const slug = req.params.slug;
  const typed = str((req.body || {}).confirm, 120).trim();
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT o.name, s.data->'ev'->>'hosts' AS hosts FROM event_owners o LEFT JOIN event_state s ON s.slug = o.slug WHERE o.slug = $1 FOR UPDATE OF o`, [slug]);
    if (!rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'not_found' }); }
    const title = String(rows[0].hosts || rows[0].name || slug).trim();
    if (!typed || (typed !== title && typed !== slug)) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'confirm_mismatch' }); }
    const r2ids = await r2IdsOf(client, slug);
    await client.query('DELETE FROM event_photos WHERE slug = $1', [slug]);
    await client.query('DELETE FROM event_state WHERE slug = $1', [slug]);
    await client.query('DELETE FROM event_owners WHERE slug = $1', [slug]);
    await client.query('DELETE FROM event_payments WHERE slug = $1', [slug]);
    await client.query('DELETE FROM reviews WHERE slug = $1 AND NOT approved', [slug]);
    await client.query('INSERT INTO deleted_slugs (slug) VALUES ($1) ON CONFLICT (slug) DO UPDATE SET deleted_at = now()', [slug]);
    await client.query('COMMIT');
    sessionVer.delete(slug); // the owner's sessions stop working, also after a restart
    eventStatus.delete(slug); eventFeatures.delete(slug); tierCache.delete(slug); managedSet.delete(slug); mustChangePw.delete(slug); termsOkSet.delete(slug);
    r2DeleteMany(slug, r2ids); r2Used.at = 0;
    console.log('event deleted by site admin', slug);
    res.json({ ok: true });
  } catch (err) {
    if (client) await client.query('ROLLBACK').catch(() => {});
    console.error('POST /api/admin/delete error', err);
    res.status(500).json({ error: 'server_error' });
  } finally {
    if (client) client.release();
  }
});
// --- Official WhatsApp Cloud API (Meta) for invitations and reminders ---
// On only when WA_PHONE_ID and WA_TOKEN are set. Only the site admin sends, from /admin, one event at a time.
// Delivery statuses come back to /api/wa/webhook (WA_VERIFY_TOKEN for Meta's check, WA_APP_SECRET to
// verify each call) and are kept on the guest in the event's JSON (g.wa), so the table itself is unchanged.
const WA = (() => {
  const phoneId = String(process.env.WA_PHONE_ID || '').trim(), token = String(process.env.WA_TOKEN || '').trim();
  if (!/^\d{5,25}$/.test(phoneId) || !token) return null;
  let base;
  try { base = new URL(String(process.env.WA_API_BASE || '').trim() || 'https://graph.facebook.com/v21.0'); } catch (e) { return null; }
  if (base.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(base.hostname)) return null; // plain http only for a local test
  return { phoneId, token, base: base.href.replace(/\/+$/, ''), lang: String(process.env.WA_LANG || 'he').trim() || 'he' };
})();
const WA_TYPE_WORD = { wedding: 'חתונה', bar: 'בר המצווה', bat: 'בת המצווה', brit: 'ברית', zeved: 'בריתה', henna: 'חינה', engage: 'אירוסין',
  birthday: 'יום הולדת', corporate: 'אירוע חברה', house: 'חנוכת בית' };
const WA_ORDER = { sent: 1, delivered: 2, read: 3 };
// one guest's phone in WhatsApp's format (country code, digits only), or '' when it can't be used
function waNumber(p) {
  const k = phoneKey(p || '');
  if (!phoneValid(k)) return '';
  return k.startsWith('+') ? k.slice(1) : '972' + k.slice(1);
}
const waClean = (v) => String(v == null ? '' : v).replace(/[\r\n\t]+/g, ' ').replace(/ {4,}/g, '   ').trim().slice(0, 200);
// the template and its values for one guest; null with a reason when the event lacks what the text needs
function waMessage(ev, g, kind, link) {
  const hosts = waClean(ev.hosts), venue = waClean(ev.venue || ev.address);
  const date = /^\d{4}-\d{2}-\d{2}$/.test(ev.date || '') ? new Date(ev.date + 'T12:00:00Z').toLocaleDateString('he-IL', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }) : '';
  const word = waClean(ev.typeLabel) || WA_TYPE_WORD[ev.type] || 'האירוע';
  if (!hosts || !date || (!venue && kind === 'invite')) return { error: !hosts ? 'missing_hosts' : !date ? 'missing_date' : 'missing_venue' };
  const name = waClean(g.name) || 'אורח';
  let name_, vals;
  if (kind === 'remind') { name_ = 'vanue_reminder'; vals = [name, word, hosts, date, link]; }
  else if (ev.type === 'wedding') { name_ = 'vanue_wedding'; vals = [name, hosts, date, venue, link]; }
  else if (ev.type === 'bar' || ev.type === 'bat') { name_ = 'vanue_mitzvah'; vals = [name, word, hosts, date, venue, link]; }
  else { name_ = 'vanue_event'; vals = [name, hosts, word, date, venue, link]; }
  return { template: name_, vals };
}
async function waSendOne(to, tpl) {
  const body = { messaging_product: 'whatsapp', to, type: 'template',
    template: { name: tpl.template, language: { code: WA.lang }, components: [{ type: 'body', parameters: tpl.vals.map((t) => ({ type: 'text', text: t })) }] } };
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 20000);
  try {
    const r = await fetch(`${WA.base}/${WA.phoneId}/messages`, { method: 'POST', signal: ctrl.signal,
      headers: { Authorization: 'Bearer ' + WA.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (r.ok && d.messages && d.messages[0] && d.messages[0].id) return { id: String(d.messages[0].id) };
    const e = d.error || {};
    return { error: { code: +e.code || r.status, msg: String(e.error_user_msg || e.message || 'HTTP ' + r.status).slice(0, 200) } };
  } catch (e) { return { error: { code: 0, msg: 'network: ' + String(e.message).slice(0, 100) } }; }
  finally { clearTimeout(t); }
}
// who gets a message: invite = everyone with a valid phone who didn't get it by WhatsApp yet; remind = no answer yet
function waPlan(data, kind, base, slug) {
  const ev = (data && data.ev) || {};
  const list = [], skipped = [];
  let reason = null;
  for (const g of (data && data.guests) || []) {
    if (kind === 'invite' && g.wa && g.wa.inv && g.wa.st !== 'failed') continue;
    if (kind === 'remind' && (g.status && g.status !== 'pending')) continue;
    const to = waNumber(g.phone);
    if (!to || !g.token) { skipped.push(waClean(g.name) || ('#' + g.id)); continue; }
    const link = `${base}/e/${encodeURIComponent(slug)}/?g=${encodeURIComponent(g.token)}`;
    const m = waMessage(ev, g, kind, link);
    if (m.error) { reason = m.error; break; }
    list.push({ id: g.id, to, tpl: m });
  }
  return { list, skipped, reason, template: list[0] ? list[0].tpl.template : null };
}
// Sending goes out in waves after one click in /admin, so the guests don't all open the site in the same minute:
// WA_WAVE_SIZE guests, then a pause of WA_WAVE_GAP_MIN minutes (400 guests = 4 waves over about 3 hours).
// Waves go out only between 08:00 and 21:00 Israel time, never on Shabbat or a holiday; one that falls outside waits for the next open hour. The queue lives in the event's JSON (data.waJob), so a restart or a night's sleep
// picks it up where it stopped.
const WA_WAVE_SIZE = Math.max(1, Math.min(500, +process.env.WA_WAVE_SIZE || 100));
const WA_WAVE_GAP_MS = Math.max(1, Math.min(240, +process.env.WA_WAVE_GAP_MIN || 60)) * 60000;
const IL_HOUR = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Jerusalem', hour: '2-digit', hourCycle: 'h23' });
const IL_WDAY = new Intl.DateTimeFormat('en-US', { timeZone: 'Asia/Jerusalem', weekday: 'short' });
// the Hebrew date of the Israel calendar day, from the runtime's own calendar data (ICU), so no yearly list and no outside service
const IL_HEB = new Intl.DateTimeFormat('en-u-ca-hebrew', { timeZone: 'Asia/Jerusalem', day: 'numeric', month: 'long' });
const ilHour = (t) => +IL_HOUR.format(new Date(t));
// Yom Tov days in Israel (one day each, Rosh Hashana two): Rosh Hashana, Yom Kippur, Sukkot, Shmini Atzeret, Pesach first and seventh day, Shavuot
const YOM_TOV = new Set(['1 Tishri', '2 Tishri', '10 Tishri', '15 Tishri', '22 Tishri', '15 Nisan', '21 Nisan', '6 Sivan']);
const isYomTov = (t) => YOM_TOV.has(IL_HEB.format(new Date(t)));
if (IL_HEB.format(new Date(Date.UTC(2026, 8, 12, 9))) !== '1 Tishri') console.warn('Hebrew calendar data missing: holidays will not pause sending (Shabbat still does)');
// Shabbat and holidays, on the safe side: from 12:00 on Friday or the eve of a holiday, all of Saturday and the holiday itself
// (the evening after is already outside the 08:00-21:00 sending hours). Returns 'shabbat', 'holiday' or ''.
function restDay(t) {
  const wd = IL_WDAY.format(new Date(t));
  if (wd === 'Sat') return 'shabbat';
  if (isYomTov(t)) return 'holiday';
  if (ilHour(t) >= 12) {
    if (wd === 'Fri') return 'shabbat';
    if (isYomTov(t + 24 * 3600e3)) return 'holiday';
  }
  return '';
}
const waQuiet = (t) => { const h = ilHour(t); return h >= 21 || h < 8 || !!restDay(t); };
// the next moment from t that is inside the sending hours (steps by 5 minutes, at most 6 days: Rosh Hashana next to Shabbat is the longest stop)
function waNextOpen(t) { let x = t; for (let i = 0; i < 1800 && waQuiet(x); i++) x += 300000; return x; }
const waBusy = new Set(); // slugs with a wave running in this process
// one change to the job (and maybe one guest) in a single transaction; returns the job after the change
async function waUpdate(slug, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [slug]);
    if (!rows.length) { await client.query('ROLLBACK'); return null; }
    const data = rows[0].data;
    const keep = fn(data);
    if (keep === false) { await client.query('ROLLBACK'); return data.waJob || null; }
    await client.query('UPDATE event_state SET data = $2 WHERE slug = $1', [slug, data]);
    await client.query('COMMIT');
    return data.waJob || null;
  } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; } finally { client.release(); }
}
async function waWave(slug) {
  if (!WA || waBusy.has(slug)) return;
  waBusy.add(slug);
  try {
    const { rows } = await pool.query('SELECT data FROM event_state WHERE slug = $1', [slug]);
    const data = rows.length && rows[0].data, job = data && data.waJob;
    if (!job || job.status !== 'running' || (job.nextAt || 0) > Date.now()) return;
    if (waQuiet(Date.now())) { await waUpdate(slug, (d) => { if (!d.waJob || d.waJob.status !== 'running') return false; d.waJob.nextAt = waNextOpen(Date.now()); }); return; }
    const batch = job.ids.slice(0, WA_WAVE_SIZE);
    let inRow = 0;
    for (const gid of batch) {
      // read the guest now: the owner may have changed the phone, or the guest answered in the meantime
      const cur = (await pool.query('SELECT data FROM event_state WHERE slug = $1', [slug])).rows[0];
      const d = cur && cur.data; const j = d && d.waJob;
      if (!j || j.status !== 'running') break; // paused or cancelled from /admin
      const g = (d.guests || []).find((x) => x.id === gid);
      const still = g && (j.kind === 'invite' ? !(g.wa && g.wa.inv && g.wa.st !== 'failed') : (!g.status || g.status === 'pending'));
      const to = g && waNumber(g.phone);
      const tpl = still && to && g.token ? waMessage(d.ev || {}, g, j.kind, `${j.base}/e/${encodeURIComponent(slug)}/?g=${encodeURIComponent(g.token)}`) : null;
      if (!tpl || tpl.error) {
        await waUpdate(slug, (dd) => { const jj = dd.waJob; if (!jj) return false; jj.ids = jj.ids.filter((x) => x !== gid); jj.skippedLate = (jj.skippedLate || 0) + 1; });
        continue;
      }
      const r = await waSendOne(to, tpl);
      const now = Date.now();
      let stop = null;
      if (r.id) inRow = 0;
      else { inRow++; if ([190, 132000, 132001, 132005, 132012, 131031, 100].includes(r.error.code) || inRow >= 10) stop = r.error.msg; }
      await waUpdate(slug, (dd) => {
        const jj = dd.waJob, gg = (dd.guests || []).find((x) => x.id === gid);
        if (gg) {
          if (r.id) {
            gg.wa = { id: r.id, st: 'sent', at: now, kind: jj ? jj.kind : 'invite', inv: (gg.wa && gg.wa.inv) || (jj && jj.kind === 'invite') };
            if (jj && jj.kind === 'invite') { gg.invSent = true; gg.invSentAt = gg.invSentAt || now; } else gg.reminded = (+gg.reminded || 0) + 1;
          } else gg.wa = { ...(gg.wa || {}), st: 'failed', at: now, kind: jj ? jj.kind : 'invite', err: r.error.msg };
        }
        if (jj) {
          jj.ids = jj.ids.filter((x) => x !== gid);
          if (r.id) jj.sent++; else { jj.failed++; if (jj.errors.length < 20) jj.errors.push(r.error.msg); }
          // a wrong token or a template Meta doesn't know fails every message: stop instead of trying them all
          if (stop) { jj.status = 'stopped'; jj.stopped = stop; }
        }
      });
      if (stop) break;
      await new Promise((ok) => setTimeout(ok, 300)); // a few messages a second inside a wave
    }
    await waUpdate(slug, (dd) => {
      const jj = dd.waJob; if (!jj || jj.status !== 'running') return false;
      if (!jj.ids.length) { jj.status = 'done'; jj.doneAt = Date.now(); jj.nextAt = null; console.log('whatsapp job done', slug, jj.kind, jj.sent, 'sent', jj.failed, 'failed'); }
      else jj.nextAt = waNextOpen(Date.now() + WA_WAVE_GAP_MS);
    });
  } catch (e) { console.error('whatsapp wave error', slug, e.message); }
  finally { waBusy.delete(slug); }
}
// every 30 seconds: start the waves that are due (also right after a restart)
async function waTick() {
  if (!WA) return;
  try {
    const { rows } = await pool.query("SELECT slug FROM event_state WHERE data->'waJob'->>'status' = 'running' AND coalesce((data->'waJob'->>'nextAt')::bigint, 0) <= $1", [Date.now()]);
    for (const r of rows) waWave(r.slug);
  } catch (e) { console.warn('whatsapp tick failed', e.message); }
}

app.get('/api/admin/wa', requireSiteAdmin, (req, res) => res.json({ on: !!WA, webhook: !!(process.env.WA_VERIFY_TOKEN && process.env.WA_APP_SECRET), waveSize: WA_WAVE_SIZE, waveGapMin: WA_WAVE_GAP_MS / 60000 }));
// dry: true returns the count and the template for the confirm box; otherwise queues the job (sent in waves)
app.post('/api/admin/events/:slug/wa-send', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  if (!WA) return res.status(409).json({ error: 'wa_off' });
  const slug = req.params.slug, kind = (req.body || {}).kind;
  if (!['invite', 'remind'].includes(kind)) return res.status(400).json({ error: 'invalid' });
  if (guestBlocked(slug)) return res.status(409).json({ error: 'event_not_approved' });
  try {
    const { rows } = await pool.query('SELECT data FROM event_state WHERE slug = $1', [slug]);
    if (!rows.length) return res.status(404).json({ error: 'not_found' });
    const cur = rows[0].data.waJob;
    if (cur && ['running', 'paused'].includes(cur.status)) return res.status(409).json({ error: 'already_sending' });
    const plan = waPlan(rows[0].data, kind, siteUrl(req), slug);
    if (plan.reason) return res.status(409).json({ error: plan.reason });
    const waves = Math.ceil(plan.list.length / WA_WAVE_SIZE);
    const out = { count: plan.list.length, template: plan.template, skipped: plan.skipped.slice(0, 50), skippedCount: plan.skipped.length,
      waves, waveSize: WA_WAVE_SIZE, minutes: Math.max(0, waves - 1) * WA_WAVE_GAP_MS / 60000, quietNow: waQuiet(Date.now()), restNow: restDay(Date.now()), opensAt: waNextOpen(Date.now()) };
    if ((req.body || {}).dry === true || !plan.list.length) return res.json(out);
    if ((req.body || {}).count !== plan.list.length) return res.status(409).json({ error: 'count_changed', ...out });
    const job = { kind, status: 'running', ids: plan.list.map((m) => m.id), total: plan.list.length, sent: 0, failed: 0, errors: [],
      base: siteUrl(req), startedAt: Date.now(), nextAt: waNextOpen(Date.now()) };
    const saved = await waUpdate(slug, (d) => { if (d.waJob && ['running', 'paused'].includes(d.waJob.status)) return false; d.waJob = job; });
    if (!saved || saved.startedAt !== job.startedAt) return res.status(409).json({ error: 'already_sending' });
    waWave(slug);
    res.json({ ...out, started: true, nextAt: job.nextAt });
  } catch (err) {
    console.error('POST /api/admin/wa-send error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
app.get('/api/admin/events/:slug/wa-job', requireSiteAdmin, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const { rows } = await pool.query("SELECT data->'waJob' AS j FROM event_state WHERE slug = $1", [req.params.slug]);
    const j = rows.length && rows[0].j;
    if (!j) return res.json(null);
    const { ids, base, ...rest } = j;
    res.json({ ...rest, left: (ids || []).length });
  } catch (err) { res.status(500).json({ error: 'server_error' }); }
});
// pause, resume or cancel a job from /admin (a message already on its way still goes)
app.post('/api/admin/events/:slug/wa-job', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const act = (req.body || {}).action;
  if (!['pause', 'resume', 'cancel'].includes(act)) return res.status(400).json({ error: 'invalid' });
  try {
    const j = await waUpdate(req.params.slug, (d) => {
      const jj = d.waJob; if (!jj) return false;
      if (act === 'pause' && jj.status === 'running') jj.status = 'paused';
      else if (act === 'resume' && jj.status === 'paused') { jj.status = 'running'; jj.nextAt = waNextOpen(Date.now()); }
      else if (act === 'cancel' && ['running', 'paused'].includes(jj.status)) { jj.status = 'cancelled'; jj.nextAt = null; }
      else return false;
    });
    if (!j) return res.status(404).json({ error: 'not_found' });
    if (act === 'resume') waWave(req.params.slug);
    res.json({ ok: true, status: j.status });
  } catch (err) { console.error('POST wa-job error', err); res.status(500).json({ error: 'server_error' }); }
});
// Meta checks the webhook address once with a GET, then sends delivery statuses with POST.
app.get('/api/wa/webhook', (req, res) => {
  const vt = String(process.env.WA_VERIFY_TOKEN || '');
  if (vt && req.query['hub.mode'] === 'subscribe' && req.query['hub.verify_token'] === vt) return res.type('text/plain').send(String(req.query['hub.challenge'] || ''));
  res.status(403).end();
});
app.post('/api/wa/webhook', async (req, res) => {
  const secret = String(process.env.WA_APP_SECRET || '');
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const got = String(req.get('x-hub-signature-256') || '');
  const want = 'sha256=' + crypto.createHmac('sha256', secret).update(raw).digest('hex');
  if (!secret || got.length !== want.length || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want))) return res.status(403).end();
  res.sendStatus(200); // answer Meta at once; the statuses are saved after
  let body; try { body = JSON.parse(raw.toString('utf8')); } catch (e) { return; }
  const statuses = [];
  for (const en of (body && body.entry) || []) for (const ch of (en && en.changes) || []) for (const st of ((ch && ch.value && ch.value.statuses) || [])) statuses.push(st);
  for (const st of statuses.slice(0, 500)) {
    const id = String(st.id || '').slice(0, 200), status = String(st.status || '');
    if (!id || !['sent', 'delivered', 'read', 'failed'].includes(status)) continue;
    try {
      const { rows } = await pool.query(`SELECT slug FROM event_state WHERE data->'guests' @> $1::jsonb LIMIT 1`, [JSON.stringify([{ wa: { id } }])]);
      if (!rows.length) continue;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const r = await client.query('SELECT data FROM event_state WHERE slug = $1 FOR UPDATE', [rows[0].slug]);
        const g = r.rows.length && (r.rows[0].data.guests || []).find((x) => x.wa && x.wa.id === id);
        if (g) {
          const cur = g.wa.st;
          // statuses can arrive out of order: only move forward, and a failure always counts
          if (status === 'failed' || cur === 'failed' ? status === 'failed' : (WA_ORDER[status] || 0) > (WA_ORDER[cur] || 0)) {
            g.wa.st = status; g.wa.at = (+st.timestamp || 0) * 1000 || Date.now();
            if (status === 'failed') g.wa.err = String((st.errors && st.errors[0] && (st.errors[0].title || st.errors[0].message)) || 'failed').slice(0, 200);
            await client.query('UPDATE event_state SET data = $2 WHERE slug = $1', [rows[0].slug, r.rows[0].data]);
          }
        }
        await client.query('COMMIT');
      } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; } finally { client.release(); }
    } catch (e) { console.warn('wa webhook status not saved', e.message); }
  }
});
app.post('/api/admin/events/:slug/send-mode', requireSiteAdmin, smallJson, async (req, res) => {
  if (req.get('x-admin-action') !== '1') return res.status(403).json({ error: 'forbidden' });
  const b = req.body || {};
  const mode = b.mode === 'admin' ? 'admin' : b.mode === 'manual' ? 'manual' : null;
  if (!mode) return res.status(400).json({ error: 'bad_mode' });
  try {
    const { rows } = await pool.query(
      "UPDATE event_state SET data = jsonb_set(data, '{sendMode}', $2::jsonb), updated_at = now() WHERE slug = $1 RETURNING slug",
      [req.params.slug, JSON.stringify({ mode, setAt: Date.now() })]
    );
    if (!rows.length) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true, mode });
  } catch (err) {
    console.error('POST /api/admin/send-mode error', err);
    res.status(500).json({ error: 'server_error' });
  }
});
// ---------- the site admin's business tools: payments, leads, reviews, reminders ----------
const ilDay = (t) => new Date(t).toLocaleDateString('en-CA', { timeZone: 'Asia/Jerusalem' });
const isYmd = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v + 'T12:00:00Z'));
const adminPost = (req, res) => { if (req.get('x-admin-action') !== '1') { res.status(403).json({ error: 'forbidden' }); return false; } return true; };

// payment tracking per event (the money itself moves outside the site)
const PAY_STATUS = new Set(['unpaid', 'partial', 'paid']);
app.post('/api/admin/events/:slug/payment', requireSiteAdmin, smallJson, async (req, res) => {
  if (!adminPost(req, res)) return;
  const b = req.body || {};
  const status = PAY_STATUS.has(b.status) ? b.status : null;
  const amount = b.amount === '' || b.amount == null ? null : Math.round(Number(b.amount));
  if (!status) return res.status(400).json({ error: 'bad_status' });
  if (amount != null && !(amount >= 0 && amount <= 100000)) return res.status(400).json({ error: 'bad_amount' });
  const paidOn = isYmd(b.paidOn) ? b.paidOn : null;
  const note = str(b.note, 300).trim();
  try {
    const own = await pool.query('SELECT 1 FROM event_owners WHERE slug = $1', [req.params.slug]);
    if (!own.rows.length) return res.status(404).json({ error: 'not_found' });
    await pool.query(`INSERT INTO event_payments (slug, status, amount, paid_on, note, updated_at) VALUES ($1, $2, $3, $4, $5, now())
      ON CONFLICT (slug) DO UPDATE SET status = $2, amount = $3, paid_on = $4, note = $5, updated_at = now()`, [req.params.slug, status, amount, paidOn, note]);
    res.json({ ok: true, payment: { status, amount, paidOn: paidOn || '', note } });
  } catch (err) { console.error('POST payment error', err); res.status(500).json({ error: 'server_error' }); }
});

// leads: people who asked about VANUE and are not customers yet
const LEAD_STAGES = new Set(['new', 'talked', 'quote', 'won', 'lost']);
const leadOut = (r) => ({ id: Number(r.id), name: r.name, phone: r.phone || '', source: r.source || '', stage: r.stage, followUp: r.follow_up || '', note: r.note || '', createdAt: r.created_at });
const LEAD_COLS = `id, name, phone, source, stage, to_char(follow_up, 'YYYY-MM-DD') AS follow_up, note, created_at`;
app.get('/api/admin/leads', requireSiteAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query(`SELECT ${LEAD_COLS} FROM leads ORDER BY (stage IN ('won','lost')), follow_up NULLS LAST, created_at DESC LIMIT 1000`);
    res.json({ leads: rows.map(leadOut) });
  } catch (err) { console.error('GET leads error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/admin/leads', requireSiteAdmin, smallJson, async (req, res) => {
  if (!adminPost(req, res)) return;
  const b = req.body || {};
  const name = str(b.name, 80).trim();
  if (!name) return res.status(400).json({ error: 'name_required' });
  const phone = str(b.phone, 30).replace(/[^\d+\-\s()]/g, '').trim();
  const source = str(b.source, 60).trim();
  const stage = LEAD_STAGES.has(b.stage) ? b.stage : 'new';
  const followUp = isYmd(b.followUp) ? b.followUp : null;
  const note = str(b.note, 1000).trim();
  const id = Number(b.id) || 0;
  try {
    if (id) {
      const { rows } = await pool.query(`UPDATE leads SET name = $2, phone = $3, source = $4, stage = $5, follow_up = $6, note = $7, updated_at = now() WHERE id = $1 RETURNING ${LEAD_COLS}`,
        [id, name, phone, source, stage, followUp, note]);
      if (!rows.length) return res.status(404).json({ error: 'not_found' });
      return res.json({ ok: true, lead: leadOut(rows[0]) });
    }
    const n = await pool.query('SELECT count(*)::int AS n FROM leads');
    if (n.rows[0].n >= 5000) return res.status(409).json({ error: 'too_many' });
    const { rows } = await pool.query(`INSERT INTO leads (name, phone, source, stage, follow_up, note) VALUES ($1, $2, $3, $4, $5, $6) RETURNING ${LEAD_COLS}`,
      [name, phone, source, stage, followUp, note]);
    res.json({ ok: true, lead: leadOut(rows[0]) });
  } catch (err) { console.error('POST leads error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/admin/leads/:id/delete', requireSiteAdmin, smallJson, async (req, res) => {
  if (!adminPost(req, res)) return;
  try {
    const r = await pool.query('DELETE FROM leads WHERE id = $1', [Number(req.params.id) || 0]);
    res.json({ ok: true, deleted: r.rowCount });
  } catch (err) { console.error('POST leads delete error', err); res.status(500).json({ error: 'server_error' }); }
});

// reviews: the site admin sends the event owner a personal link after the event; a review shows on the home page only after he approves it
const reviewToken = (slug) => crypto.createHmac('sha256', SESSION_SECRET).update('review:' + slug).digest('base64url').slice(0, 22);
const reviewOk = (slug, t) => { if (typeof t !== 'string' || t.length !== 22) return false; const a = Buffer.from(reviewToken(slug)), b = Buffer.from(t); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const TYPE_HE = { wedding: 'חתונה', bar: 'בר מצווה', bat: 'בת מצווה', brit: 'ברית', zeved: 'בריתה', henna: 'חינה', engage: 'אירוסין', birthday: 'יום הולדת', corporate: 'אירוע חברה', house: 'חנוכת בית' };
app.get('/api/admin/events/:slug/review-link', requireSiteAdmin, async (req, res) => {
  const slug = req.params.slug;
  const { rows } = await pool.query('SELECT name FROM event_owners WHERE slug = $1', [slug]).catch(() => ({ rows: [] }));
  if (!rows.length) return res.status(404).json({ error: 'not_found' });
  res.json({ url: siteUrl(req) + '/review/' + encodeURIComponent(slug) + '?t=' + reviewToken(slug), name: rows[0].name || '' });
});
app.get('/help', (req, res) => { res.set('Cache-Control', 'no-cache'); res.sendFile(path.join(__dirname, 'public', 'help.html')); });
app.get('/review/:slug', (req, res) => {
  res.set('Cache-Control', 'no-store'); res.set('X-Robots-Tag', 'noindex');
  res.sendFile(path.join(__dirname, 'public', 'review.html'));
});
app.get('/api/review/:slug', async (req, res) => {
  const slug = req.params.slug;
  if (!reviewOk(slug, String(req.query.t || ''))) return res.status(403).json({ error: 'bad_link' });
  try {
    const { rows } = await pool.query(`SELECT o.name, s.data->'ev'->>'hosts' AS hosts, s.data->'ev'->>'type' AS type FROM event_owners o LEFT JOIN event_state s ON s.slug = o.slug WHERE o.slug = $1`, [slug]);
    if (!rows.length) return res.status(404).json({ error: 'not_found' });
    const rv = (await pool.query('SELECT name, rating, body FROM reviews WHERE slug = $1', [slug])).rows[0] || null;
    res.json({ hosts: rows[0].hosts || '', name: String(rows[0].name || '').trim().split(/\s+/)[0] || '', type: TYPE_HE[rows[0].type] || '', review: rv });
  } catch (err) { console.error('GET review error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/review/:slug', smallJson, async (req, res) => {
  const slug = req.params.slug, b = req.body || {};
  if (rateLimited('review:' + req.ip, 20, 60 * 60 * 1000)) return res.status(429).json({ error: 'too_many_attempts' });
  if (!reviewOk(slug, String(b.t || ''))) return res.status(403).json({ error: 'bad_link' });
  const rating = Math.round(Number(b.rating));
  const name = str(b.name, 40).replace(/[<>]/g, '').trim();
  const body = str(b.body, 600).replace(/[<>]/g, '').trim();
  if (!(rating >= 1 && rating <= 5)) return res.status(400).json({ error: 'bad_rating' });
  if (!name) return res.status(400).json({ error: 'name_required' });
  if (body.length < 5) return res.status(400).json({ error: 'body_required' });
  if (b.consent !== true) return res.status(400).json({ error: 'consent_required' });
  try {
    const { rows } = await pool.query(`SELECT s.data->'ev'->>'type' AS type FROM event_owners o LEFT JOIN event_state s ON s.slug = o.slug WHERE o.slug = $1`, [slug]);
    if (!rows.length) return res.status(404).json({ error: 'not_found' });
    // an edited review goes back to waiting for approval
    await pool.query(`INSERT INTO reviews (slug, name, event_type, rating, body) VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (slug) DO UPDATE SET name = $2, event_type = $3, rating = $4, body = $5, approved = false, created_at = now()`,
      [slug, name, TYPE_HE[rows[0].type] || '', rating, body]);
    notifyAdmin('VANUE: ביקורת חדשה', `התקבלה ביקורת חדשה (${rating} כוכבים). היא תופיע באתר רק אחרי שתאשר אותה ב-/admin.`, 'star');
    res.json({ ok: true });
  } catch (err) { console.error('POST review error', err); res.status(500).json({ error: 'server_error' }); }
});
app.get('/api/reviews', async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT name, event_type, rating, body FROM reviews WHERE approved ORDER BY created_at DESC LIMIT 6');
    res.set('Cache-Control', 'public, max-age=300');
    res.json({ reviews: rows.map((r) => ({ name: r.name, type: r.event_type || '', rating: r.rating, body: r.body })) });
  } catch (err) { res.json({ reviews: [] }); }
});
app.get('/api/admin/reviews', requireSiteAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query(`SELECT r.id, r.slug, r.name, r.event_type, r.rating, r.body, r.approved, r.created_at, s.data->'ev'->>'hosts' AS hosts
      FROM reviews r LEFT JOIN event_state s ON s.slug = r.slug ORDER BY r.approved, r.created_at DESC LIMIT 500`);
    res.json({ reviews: rows.map((r) => ({ id: Number(r.id), slug: r.slug, name: r.name, type: r.event_type || '', rating: r.rating, body: r.body, approved: r.approved, createdAt: r.created_at, hosts: r.hosts || '' })) });
  } catch (err) { console.error('GET admin reviews error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/admin/reviews/:id', requireSiteAdmin, smallJson, async (req, res) => {
  if (!adminPost(req, res)) return;
  const id = Number(req.params.id) || 0, act = (req.body || {}).action;
  try {
    let r;
    if (act === 'approve' || act === 'hide') r = await pool.query('UPDATE reviews SET approved = $2 WHERE id = $1', [id, act === 'approve']);
    else if (act === 'delete') r = await pool.query('DELETE FROM reviews WHERE id = $1', [id]);
    else return res.status(400).json({ error: 'bad_action' });
    if (!r.rowCount) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true });
  } catch (err) { console.error('POST admin review error', err); res.status(500).json({ error: 'server_error' }); }
});

// reminders to the site admin: 3 days before an event (check in with the customer) and 1-14 days after it (ask for a review)
async function computeReminders() {
  const { rows } = await pool.query(`SELECT o.slug, o.name, o.phone, s.data->'ev'->>'hosts' AS hosts, s.data->'ev'->>'date' AS date,
      (SELECT 1 FROM reviews rv WHERE rv.slug = o.slug) AS has_review
    FROM event_owners o JOIN event_state s ON s.slug = o.slug WHERE o.status = 'approved'`);
  const done = new Map((await pool.query('SELECT key, done_at, pushed_at FROM admin_reminders')).rows.map((r) => [r.key, r]));
  const today = ilDay(Date.now()), day = (s) => Date.parse(s + 'T12:00:00Z') / 864e5;
  const out = [];
  for (const r of rows) {
    if (!isYmd(r.date || '')) continue;
    const diff = Math.round(day(r.date) - day(today));
    const base = { slug: r.slug, title: r.hosts || r.name || r.slug, owner: r.name || '', phone: r.phone || '', date: r.date, days: diff };
    if (diff >= 0 && diff <= 3) out.push({ ...base, kind: 'checkin', key: 'checkin:' + r.slug + ':' + r.date });
    if (diff <= -1 && diff >= -14 && !r.has_review) out.push({ ...base, kind: 'review', key: 'review:' + r.slug + ':' + r.date });
  }
  return out.map((x) => ({ ...x, done: !!(done.get(x.key) && done.get(x.key).done_at), pushed: !!(done.get(x.key) && done.get(x.key).pushed_at) }))
    .sort((a, b) => a.done - b.done || Math.abs(a.days) - Math.abs(b.days));
}
app.get('/api/admin/reminders', requireSiteAdmin, async (req, res) => {
  try { res.json({ reminders: await computeReminders() }); } catch (err) { console.error('GET reminders error', err); res.status(500).json({ error: 'server_error' }); }
});
app.post('/api/admin/reminders/done', requireSiteAdmin, smallJson, async (req, res) => {
  if (!adminPost(req, res)) return;
  const key = str((req.body || {}).key, 200);
  if (!/^(checkin|review):[\w-]{1,80}:\d{4}-\d{2}-\d{2}$/.test(key)) return res.status(400).json({ error: 'bad_key' });
  const undo = (req.body || {}).undo === true;
  try {
    await pool.query(`INSERT INTO admin_reminders (key, done_at) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET done_at = $2`, [key, undo ? null : new Date()]);
    res.json({ ok: true });
  } catch (err) { console.error('POST reminders done error', err); res.status(500).json({ error: 'server_error' }); }
});
// one push to the admin's phone per reminder, through ntfy, between 07:00 and 21:00 Israel time and never on Shabbat or a holiday.
// No customer contact details go out, only the event name.
async function reminderTick() {
  try {
    if (!ntfyTopic() || waQuiet(Date.now())) return;
    for (const r of await computeReminders()) {
      if (r.done || r.pushed) continue;
      const claim = await pool.query(`INSERT INTO admin_reminders (key, pushed_at) VALUES ($1, now()) ON CONFLICT (key) DO UPDATE SET pushed_at = now() WHERE admin_reminders.pushed_at IS NULL RETURNING key`, [r.key]);
      if (!claim.rows.length) continue;
      const when = r.days === 0 ? 'היום' : r.days === 1 ? 'מחר' : r.days > 0 ? `בעוד ${r.days} ימים` : '';
      if (r.kind === 'checkin') notifyAdmin('VANUE: אירוע מתקרב', `האירוע של ${String(r.title).slice(0, 60)} ${when}. זה זמן טוב לשיחה עם הלקוח.`, 'calendar');
      else notifyAdmin('VANUE: לבקש ביקורת', `האירוע של ${String(r.title).slice(0, 60)} עבר. אפשר לשלוח ללקוח בקשה לביקורת מ-/admin.`, 'star');
    }
  } catch (err) { console.warn('reminder tick failed:', err.message); }
}
app.get('/api/admin/events', requireSiteAdmin, async (req, res) => {
  try {
    const { rows } = await pool.query(`
      SELECT o.slug, o.name, o.phone, o.created_at, o.status, o.features, o.tier, o.managed, o.terms_at, o.terms_ver, s.data, s.updated_at,
        (SELECT COUNT(*)::int FROM event_photos p WHERE p.slug = o.slug) AS photo_count,
        pay.status AS pay_status, pay.amount AS pay_amount, to_char(pay.paid_on, 'YYYY-MM-DD') AS pay_on, pay.note AS pay_note,
        (SELECT approved FROM reviews rv WHERE rv.slug = o.slug) AS review_state
      FROM event_owners o
      LEFT JOIN event_state s ON s.slug = o.slug
      LEFT JOIN event_payments pay ON pay.slug = o.slug
      ORDER BY o.created_at DESC
    `);
    const events = rows.map(r => {
      const guests = (r.data && r.data.guests) || [];
      const ev = (r.data && r.data.ev) || {};
      return {
        slug: r.slug,
        status: r.status,
        features: [...parseFeatures(r.features)],
        tier: r.tier || '',
        managed: !!r.managed,
        termsAt: r.terms_ver === TERMS_VERSION ? r.terms_at : null,
        ownerName: r.name,
        ownerPhone: r.phone,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        eventTitle: ev.hosts || null,
        guestCount: guests.length,
        rsvpYes: guests.filter(g => g.status === 'yes').length,
        rsvpNo: guests.filter(g => g.status === 'no').length,
        rsvpPending: guests.filter(g => !g.status || g.status === 'pending').length,
        photoCount: r.photo_count || 0,
        sendMode: sendModeOf(r.data),
        eventDate: /^\d{4}-\d{2}-\d{2}$/.test(ev.date || '') ? ev.date : '',
        payment: { status: r.pay_status || 'unpaid', amount: r.pay_amount, paidOn: r.pay_on || '', note: r.pay_note || '' },
        review: r.review_state == null ? '' : r.review_state ? 'approved' : 'waiting'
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
      totalEvents: rows.filter((r) => r.status === 'approved').length,
      totalGuestsInvited: events.reduce((s, e) => s + e.guestCount, 0),
      totalRsvpYes: events.reduce((s, e) => s + e.rsvpYes, 0),
      payingCustomers: 0,
      revenueThisMonth: 0
    };
    totals.paywall = paywallOn();
    totals.signupOpen = signupOpen();
    totals.pendingApproval = rows.filter(r => r.status === 'pending').length;
    res.json({ events, totals });
  } catch (err) {
    console.error('GET /api/admin/events error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get(['/', '/signup', '/login', '/reset', '/terms', '/privacy', '/accessibility'], (req, res) => {
  res.set('Cache-Control', 'no-cache');
  const m = PAGE_META[req.path] || [DEFAULT_OG_TITLE, DEFAULT_OG_DESC];
  res.send(renderIndex(m[0], m[1], req));
});
const icsEsc = (t) => String(t || '').replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r\n|\r|\n/g, '\\n');
const ICS_TZ = ['BEGIN:VTIMEZONE', 'TZID:Asia/Jerusalem', 'BEGIN:DAYLIGHT', 'TZOFFSETFROM:+0200', 'TZOFFSETTO:+0300', 'DTSTART:19700327T020000',
  'RRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=23,24,25,26,27,28,29;BYDAY=FR', 'TZNAME:IDT', 'END:DAYLIGHT', 'BEGIN:STANDARD', 'TZOFFSETFROM:+0300',
  'TZOFFSETTO:+0200', 'DTSTART:19701025T020000', 'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU', 'TZNAME:IST', 'END:STANDARD', 'END:VTIMEZONE'];
app.get('/e/:slug/event.ics', async (req, res) => {
  if (guestBlocked(req.params.slug) && !isOwner(req, req.params.slug)) return res.status(404).send('not found');
  try {
    const { rows } = await pool.query("SELECT data->'ev' AS ev FROM event_state WHERE slug = $1", [req.params.slug]);
    const ev = rows[0] && rows[0].ev;
    if (!ev || !/^\d{4}-\d{2}-\d{2}$/.test(ev.date || '')) return res.status(404).send('not found');
    const [hh, mm] = (/^\d{1,2}:\d{2}$/.test(ev.time || '') ? ev.time : '19:00').split(':').map(Number);
    const start = new Date(Date.UTC(+ev.date.slice(0, 4), +ev.date.slice(5, 7) - 1, +ev.date.slice(8, 10), hh, mm));
    const end = new Date(start.getTime() + 5 * 3600e3);
    const f = (d) => d.toISOString().replace(/[-:]/g, '').slice(0, 15); // local wall time, tagged with TZID
    const ics = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//VANUE//he', 'CALSCALE:GREGORIAN', ...ICS_TZ, 'BEGIN:VEVENT',
      `UID:${req.params.slug}@magiim`, 'DTSTAMP:' + new Date().toISOString().replace(/[-:]/g, '').split('.')[0] + 'Z',
      'DTSTART;TZID=Asia/Jerusalem:' + f(start), 'DTEND;TZID=Asia/Jerusalem:' + f(end),
      'SUMMARY:' + icsEsc(ev.hosts ? `האירוע של ${ev.hosts}` : 'אירוע'), 'LOCATION:' + icsEsc([ev.venue, ev.address].filter(Boolean).join(', ')),
      'DESCRIPTION:' + icsEsc(ev.pre), 'END:VEVENT', 'END:VCALENDAR'].join('\r\n');
    res.set({ 'Content-Type': 'text/calendar; charset=utf-8', 'Content-Disposition': 'attachment; filename="event.ics"' });
    res.send(ics);
  } catch (err) {
    console.error('ics error', err);
    res.status(500).send('error');
  }
});
// Link preview picture: the owner's own uploaded picture if they chose one, otherwise
// this event's invitation drawn on the server (cached until the invitation changes).
// Drawn in a short-lived child process: the image library keeps memory it never gives back,
// so drawing inside the server would slowly use up the free plan's 512 MB.
const { execFile } = require('child_process');
const ogBusy = new Map();
function renderOgIsolated(key, ev) {
  if (ogBusy.has(key)) return ogBusy.get(key);
  const pr = new Promise((ok, no) => {
    const child = execFile(process.execPath, [path.join(__dirname, 'og-cli.js')],
      { encoding: 'buffer', maxBuffer: 4e6, timeout: 30000 },
      (e, out) => (e || !out || !out.length ? no(e || new Error('empty image')) : ok(out)));
    child.stdin.end(JSON.stringify(ev));
  }).finally(() => ogBusy.delete(key));
  ogBusy.set(key, pr);
  return pr;
}
const OG_FIELDS = ['design', 'font', 'type', 'typeLabel', 'pre', 'hosts', 'parents', 'date', 'time', 'timeLabel', 'chuppah', 'venue', 'address', 'hide'];
const ogVersion = (ev) => crypto.createHash('sha1').update(JSON.stringify(OG_FIELDS.map((k) => ev[k] == null ? null : ev[k]))).digest('hex').slice(0, 10);
const ogCache = new Map();
app.get('/e/:slug/og.jpg', async (req, res) => {
  if (guestBlocked(req.params.slug)) return res.redirect('/img/og.jpg');
  try {
    const { rows } = await pool.query("SELECT data->'ev' AS ev FROM event_state WHERE slug = $1", [req.params.slug]);
    const ev = rows[0] && rows[0].ev;
    if (!ev) return res.redirect('/img/og.jpg');
    // the owner's own message picture, or else their own uploaded invitation design
    const own = (ev.waSrc === 'custom' && decodePhoto(ev.waImg)) || (ev.design === 'custom' && decodePhoto(ev.customImg));
    if (own) {
      res.set({ 'Content-Type': own.mime, 'Cache-Control': 'public, max-age=3600' });
      return res.send(own.bytes);
    }
    const key = req.params.slug + ':' + ogVersion(ev);
    let buf = ogCache.get(key);
    if (!buf) {
      const { waImg, customImg, hallImg, ...slim } = ev;
      buf = await renderOgIsolated(key, slim);
      ogCache.set(key, buf);
      if (ogCache.size > 200) ogCache.delete(ogCache.keys().next().value);
    }
    res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=3600' });
    res.send(buf);
  } catch (err) {
    console.error('og image', err.message);
    res.redirect('/img/og.jpg');
  }
});
app.get(['/e/:slug', '/e/:slug/*'], async (req, res) => {
  let title = DEFAULT_OG_TITLE, desc = DEFAULT_OG_DESC, ogImg = null;
  if (!guestBlocked(req.params.slug)) try {
    const { rows } = await pool.query("SELECT (data->'ev') - 'customImg' - 'hallImg' - 'waImg' AS ev, length(data->'ev'->>'waImg') AS walen, length(data->'ev'->>'customImg') AS cilen FROM event_state WHERE slug = $1", [req.params.slug]);
    const ev = rows[0] && rows[0].ev;
    if (ev) ogImg = `/e/${encodeURIComponent(req.params.slug)}/og.jpg?v=${ev.waSrc === 'custom' && rows[0].walen ? 'c' + rows[0].walen : ev.design === 'custom' && rows[0].cilen ? 'd' + rows[0].cilen : ogVersion(ev)}`;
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
  res.send(renderIndex(title, desc, req, ogImg));
});

// Bad or too-big request bodies get a short JSON error, never a stack trace.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const code = err.status || err.statusCode || 500;
  if (code >= 500) console.error('request error', err.message);
  res.status(code).json({ error: code === 413 ? 'too_big' : code < 500 ? 'bad_request' : 'server_error' });
});

// Free Render services sleep after ~15 min without visits, so the first guest waits ~1 min.
// The app visits its own public address every 10 minutes to stay awake (free: one service fits
// in Render's 750 free hours a month). A tiny DB query twice a day keeps the free Supabase
// project from pausing after a quiet week. Set KEEP_AWAKE=0 to turn both off.
function startKeepAwake() {
  if (process.env.KEEP_AWAKE === '0') return;
  const base = process.env.RENDER_EXTERNAL_URL;
  if (base && typeof fetch === 'function') {
    setInterval(() => {
      // nights 00:00-07:00 Israel time: no self-ping, so the free service can sleep and save hours
      // (a visitor at night waits about a minute while it wakes up)
      const h = +new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Jerusalem', hour: '2-digit', hourCycle: 'h23' }).format(new Date());
      if (h < 7) return;
      fetch(base.replace(/\/$/, '') + '/healthz', { signal: AbortSignal.timeout(20000) })
        .catch((err) => console.warn('keep-awake ping failed:', err.message));
    }, 10 * 60 * 1000).unref();
  }
  setInterval(() => {
    pool.query('select 1').catch((err) => console.warn('db keep-alive failed:', err.message));
  }, 12 * 60 * 60 * 1000).unref();
}

// Guest lists are deleted 15 days after the event date (terms and privacy policy say so).
// A date that was typed in after it had already passed (e.g. a wrong year) counts from when it was
// typed in (ev.dateSetAt), so the owner has 15 days to notice and fix it before anything is deleted.
// Only events dated from PURGE_FROM on: an event that was already over 15 days past when this
// started is never touched automatically (his call, nothing deleted on the first run).
const PURGE_FROM = '2026-11-15';
async function purgeOldGuests() {
  const cutoff = new Date(Date.now() - 15 * 86400000).toLocaleDateString('en-CA', { timeZone: 'Asia/Jerusalem' });
  try {
    const { rows } = await pool.query(
      `SELECT slug FROM event_state WHERE data->'ev'->>'date' ~ '^\\d{4}-\\d{2}-\\d{2}$'
         AND data->'ev'->>'date' < $1 AND data->'ev'->>'date' >= $2 AND jsonb_array_length(coalesce(data->'guests','[]'::jsonb)) > 0
         AND coalesce(CASE WHEN data->'ev'->>'dateSetAt' ~ '^\\d{1,15}$' THEN (data->'ev'->>'dateSetAt')::bigint END, 0) < $3`,
      [cutoff, PURGE_FROM, Date.now() - 15 * 86400000]
    );
    for (const r of rows) {
      await pool.query(
        `UPDATE event_state SET data = data || jsonb_build_object('guests', '[]'::jsonb, 'seatOf', '{}'::jsonb, 'guestsPurgedAt', to_jsonb(now()::text)), updated_at = now() WHERE slug = $1`,
        [r.slug]
      );
      console.log('guest list deleted 15 days after the event:', r.slug);
    }
  } catch (err) { console.warn('guest purge failed:', err.message); }
}

// Gallery photos are deleted 30 days after the event date (terms and privacy policy say so), and
// uploads close on that same day, so nothing is uploaded and then deleted. Same safeguards as the
// guest lists: a date typed in after it had passed counts from when it was typed in (ev.dateSetAt),
// and only events dated from PURGE_FROM on are touched.
const PHOTO_KEEP_DAYS = 30;
const daysAgoIL = (n) => new Date(Date.now() - n * 86400000).toLocaleDateString('en-CA', { timeZone: 'Asia/Jerusalem' });
function galleryClosed(ev) {
  if (!ev || !/^\d{4}-\d{2}-\d{2}$/.test(ev.date || '')) return false;
  const setAt = /^\d{1,15}$/.test(String(ev.dateSetAt || '')) ? +ev.dateSetAt : 0;
  return ev.date < daysAgoIL(PHOTO_KEEP_DAYS) && setAt < Date.now() - PHOTO_KEEP_DAYS * 86400000;
}
// The events whose photos are due for deletion now (also used for the check before turning this on).
const PHOTO_PURGE_SQL = `SELECT s.slug, count(p.id)::int AS n FROM event_state s JOIN event_photos p ON p.slug = s.slug
  WHERE s.data->'ev'->>'date' ~ '^\\d{4}-\\d{2}-\\d{2}$' AND s.data->'ev'->>'date' < $1 AND s.data->'ev'->>'date' >= $2
    AND coalesce(CASE WHEN s.data->'ev'->>'dateSetAt' ~ '^\\d{1,15}$' THEN (s.data->'ev'->>'dateSetAt')::bigint END, 0) < $3
  GROUP BY s.slug`;
async function purgeOldPhotos() {
  try {
    const { rows } = await pool.query(PHOTO_PURGE_SQL, [daysAgoIL(PHOTO_KEEP_DAYS), PURGE_FROM, Date.now() - PHOTO_KEEP_DAYS * 86400000]);
    for (const r of rows) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['photos:' + r.slug]);
        const r2ids = await r2IdsOf(client, r.slug);
        const del = await client.query('DELETE FROM event_photos WHERE slug = $1', [r.slug]);
        // the mark lets a restore from an older backup skip these photos
        await client.query(`UPDATE event_state SET data = data || jsonb_build_object('photosPurgedAt', to_jsonb(now()::text)), updated_at = now() WHERE slug = $1`, [r.slug]);
        await client.query('COMMIT');
        r2DeleteMany(r.slug, r2ids); r2Used.at = 0;
        console.log('gallery photos deleted 30 days after the event:', r.slug, del.rowCount);
      } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; } finally { client.release(); }
    }
  } catch (err) { console.warn('photo purge failed:', err.message); }
}
async function purgeOld() { await purgeOldGuests(); await purgeOldPhotos(); }

initDb()
  .then(() => {
    setTimeout(purgeOld, 60 * 1000).unref();
    setTimeout(waTick, 15 * 1000).unref(); setInterval(waTick, 30 * 1000).unref();
    setInterval(purgeOld, 12 * 60 * 60 * 1000).unref();
    setTimeout(reminderTick, 30 * 1000).unref(); setInterval(reminderTick, 30 * 60 * 1000).unref();
    app.listen(PORT, () => console.log(`VANUE server listening on ${PORT}`));
    startKeepAwake();
  })
  .catch((err) => {
    console.error('Failed to init DB', err);
    process.exit(1);
  });

// Draws an event's invitation as the WhatsApp/Facebook link preview (1200x630 PNG),
// on the server, so every shared link shows the real invitation without anyone opening a page first.
const fs = require('fs');
const path = require('path');
const { Resvg } = require('@resvg/resvg-js');
const jpeg = require('jpeg-js');

const FONT_DIR = path.join(__dirname, 'fonts');
const FONT_FILES = fs.readdirSync(FONT_DIR).filter((f) => f.endsWith('.ttf')).map((f) => path.join(FONT_DIR, f));
const IMG_DIR = path.join(__dirname, 'public', 'img');

const TYPES = { wedding: 'חתונה', bar: 'בר מצווה', bat: 'בת מצווה', brit: 'ברית', zeved: 'בריתה', henna: 'חינה', engage: 'אירוסין', birthday: 'יום הולדת', corporate: 'אירוע חברה', house: 'חנוכת בית' };
const PHOTO = { bg: '#f1ece4', ink: '#5e4e40', ac: '#a08a72' };
const AREA = { p1: { t: 25, b: 23, x: 22 }, p2: { t: 24, b: 9, x: 15 }, p3: { t: 17, b: 17, x: 15 }, p4: { t: 15, b: 15, x: 12 }, p5: { t: 19, b: 19, x: 18 }, p6: { t: 8, b: 50, x: 12 } };
const BASE_COLORS = { p5: { bg: '#f2f1ec', ink: '#45503a', ac: '#7d8a62' } };
const TONES = {
  champ: { bg: '#f8f0e2', ink: '#5b4a36', ac: '#b08f58' }, blush: { bg: '#f9eeea', ink: '#6b4a48', ac: '#b07f78' },
  pearl: { bg: '#f6f5f2', ink: '#3f3f3f', ac: '#8a8a86' }, sand: { bg: '#f0e6d7', ink: '#4f4030', ac: '#9c8160' },
  mist: { bg: '#eef2f6', ink: '#2f4151', ac: '#6f8597' }, navy: { bg: '#1f2a3c', ink: '#f1e7d2', ac: '#d1ae66' },
  black: { bg: '#141414', ink: '#f0e8d8', ac: '#c9a45c' }, burg: { bg: '#5a1f2a', ink: '#f7ebe2', ac: '#ddb873' },
};
const SERIF = new Set(['frank', 'david', 'bellefair', 'noto', 'suez']);

const DARK_TO_LIGHT = { navy: 'champ', black: 'pearl', burg: 'blush' }; // dark tones were removed
function design(id) {
  const m = /^p([1-6])(?:-([a-z]+))?$/.exec(String(id || ''));
  if (m && DARK_TO_LIGHT[m[2]]) m[2] = DARK_TO_LIGHT[m[2]];
  if (!m || (m[2] && !TONES[m[2]])) return { img: 'p2.jpg', area: AREA.p2, c: PHOTO };
  const base = 'p' + m[1];
  return { img: m[2] ? `v/${base}-${m[2]}.jpg` : `${base}.jpg`, area: AREA[base], c: m[2] ? TONES[m[2]] : (BASE_COLORS[base] || PHOTO) };
}
const esc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
function fmtDate(d) {
  if (!d) return '';
  try { return new Date(d + 'T12:00').toLocaleDateString('he-IL', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }); } catch (e) { return ''; }
}
// rough wrap: Hebrew glyphs average about half the font size wide
function wrap(text, size, maxW) {
  const words = String(text || '').trim().split(/\s+/).filter(Boolean);
  const lines = []; let cur = '';
  const per = Math.max(4, Math.floor(maxW / (size * 0.45)));
  for (const w of words) {
    if (cur && (cur + ' ' + w).length > per) { lines.push(cur); cur = w; } else cur = cur ? cur + ' ' + w : w;
  }
  if (cur) lines.push(cur);
  return lines.slice(0, 3);
}

function renderOg(ev) {
  ev = ev || {};
  const D = design(ev.design);
  const c = D.c;
  const hid = (k) => !!((ev.hide || {})[k]);
  let photo = '';
  try { photo = 'data:image/jpeg;base64,' + fs.readFileSync(path.join(IMG_DIR, D.img)).toString('base64'); } catch (e) {}
  const W = 1200, H = 630, CH = 590, CW = Math.round(CH * 3 / 5), CX = (W - CW) / 2, CY = (H - CH) / 2;
  const serif = SERIF.has(ev.font) || !ev.font;
  const f1 = serif ? 'Frank Ruhl Libre' : 'Assistant';
  const u = CW / 100; // 1% of card width
  const a = D.area;
  const tx0 = CX + CW * a.x / 100, tw = CW * (1 - 2 * a.x / 100), top = CY + CH * a.t / 100, bot = CY + CH * (1 - a.b / 100);
  const cx = CX + CW / 2;
  const tl = ev.timeLabel == null ? 'קבלת פנים' : ev.timeLabel;
  const items = []; // [lines, size, color, font, weight, gapAfter]
  const add = (text, size, color, font, weight, gap, max) => { const ls = wrap(text, size, tw); if (ls.length) items.push({ ls: ls.slice(0, max || 3), size, color, font, weight, gap }); };
  if (!hid('pre')) add(ev.pre, 4.4 * u, c.ink, f1, 400, 2.5 * u, 3);
  if (!hid('names')) add(ev.hosts, 10.8 * u, c.ink, f1, 500, 1.6 * u, 2);
  if (!hid('type')) add(ev.typeLabel || TYPES[ev.type] || '', 3.8 * u, c.ac, 'Assistant', 400, 2 * u, 1);
  const P = ev.parents || {};
  const pr = P.r || {}, pl = P.l || {};
  const hasParents = !hid('parents') && (String(pr.n || '').trim() || String(pl.n || '').trim());
  items.push({ rule: true, gap: 3 * u });
  if (!hid('date')) add(fmtDate(ev.date), 6.3 * u, c.ink, f1, 400, 1.2 * u, 2);
  const chup = ev.type === 'wedding' && /^\d{1,2}:\d{2}$/.test(ev.chuppah || '');
  if (!hid('time') && ev.time) add((tl ? tl + ' ' : '') + ev.time, 4.4 * u, c.ink, f1, 400, chup ? 0.8 * u : 3 * u, 1);
  if (!hid('time') && chup) add('חופה וקידושים ' + ev.chuppah, 4.4 * u, c.ink, f1, 400, 3 * u, 1);
  if (!hid('venue')) add(ev.venue, 6.1 * u, c.ink, f1, 400, 1.2 * u, 2);
  if (!hid('addr')) add(ev.address, 4.2 * u, c.ink, f1, 400, 2.5 * u, 2);
  if (hasParents) items.push({ parents: [pr, pl], size: 4.1 * u, gap: 0 });
  const lh = 1.25;
  const hOf = (it) => it.rule ? 1 : it.parents ? it.size * lh * 2 : it.ls.length * it.size * lh;
  let total = items.reduce((s, it) => s + hOf(it) + it.gap, 0);
  const scale = total > bot - top ? (bot - top) / total : 1;
  let y = top + Math.max(0, (bot - top - total * scale) / 2);
  let out = '';
  for (const it of items) {
    if (it.rule) { out += `<line x1="${cx - 7 * u}" x2="${cx + 7 * u}" y1="${y}" y2="${y}" stroke="${c.ac}" stroke-width="1.2"/>`; y += (1 + it.gap) * scale; continue; }
    const s = it.size * scale;
    if (it.parents) {
      it.parents.forEach((p, i) => {
        const px = cx + (i === 0 ? 1 : -1) * tw / 4;
        out += `<text x="${px}" y="${y + s}" font-family="Assistant" font-weight="600" font-size="${s * 0.85}" fill="${c.ac}" text-anchor="middle" direction="rtl">${esc(p.t || '')}</text>`;
        out += `<text x="${px}" y="${y + s * 2.3}" font-family="${f1}" font-size="${s}" fill="${c.ink}" text-anchor="middle" direction="rtl">${esc(p.n || '')}</text>`;
      });
      y += hOf(it) * scale + it.gap * scale; continue;
    }
    for (const l of it.ls) {
      y += s * lh;
      out += `<text x="${cx}" y="${y - s * 0.28}" font-family="${it.font}" font-weight="${it.weight}" font-size="${s}" fill="${it.color}" text-anchor="middle" direction="rtl">${esc(l)}</text>`;
    }
    y += it.gap * scale;
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">
<defs><filter id="sh" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="10" stdDeviation="14" flood-color="#28190a" flood-opacity=".35"/></filter>
<clipPath id="card"><rect x="${CX}" y="${CY}" width="${CW}" height="${CH}"/></clipPath></defs>
<rect width="${W}" height="${H}" fill="${c.bg}"/>
<rect x="${CX}" y="${CY}" width="${CW}" height="${CH}" fill="${c.bg}" filter="url(#sh)"/>
${photo ? `<image href="${photo}" x="${CX}" y="${CY}" width="${CW}" height="${CH}" preserveAspectRatio="xMidYMid slice" clip-path="url(#card)"/>` : ''}
${out}
</svg>`;
  const r = new Resvg(svg, { font: { fontFiles: FONT_FILES, loadSystemFonts: false, defaultFontFamily: 'Frank Ruhl Libre' }, fitTo: { mode: 'original' } });
  const img = r.render();
  return jpeg.encode({ data: img.pixels, width: img.width, height: img.height }, 86).data;
}
module.exports = { renderOg };

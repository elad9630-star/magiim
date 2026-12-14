// Draws one link-preview picture and exits (see renderOgIsolated in server.js).
const { renderOg } = require('./og-render');
let s = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { s += d; });
process.stdin.on('end', () => { process.stdout.write(renderOg(JSON.parse(s || '{}'))); });

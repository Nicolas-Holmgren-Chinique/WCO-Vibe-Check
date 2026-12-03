'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { scanFolder } = require('./lib/scan-files');
const { scanUrl } = require('./lib/scan-url');
const gemini = require('./lib/gemini');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 4000;
const MAX_BODY_BYTES = 10 * 1024 * 1024;
const ALLOWED_HOSTS = [`localhost:${PORT}`, `127.0.0.1:${PORT}`];

const PAGES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

class UserError extends Error {}

// ---------- Score ----------

// Share of the score that survives each finding. Multiplying means every single fix raises the score,
// and one critical finding alone already means a D.
const KEEP = { critical: 0.65, high: 0.88, medium: 0.96, low: 0.99 };
const ORDER = Object.keys(KEEP);

function grade(findings) {
  const score = Math.floor(findings.reduce((left, f) => left * KEEP[f.severity], 100));
  const letter = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  return { score, letter };
}

// ---------- API ----------

async function resolveFolder(typed) {
  const root = path.resolve(__dirname, typed);
  const stat = await fs.promises.stat(root).catch(() => null);
  if (!stat) throw new UserError(`No folder found at ${root}. Check the path and try again.`);
  if (!stat.isDirectory()) throw new UserError('That path is a file. Enter the folder that contains it.');
  return root;
}

/** A full scan can find the same line on disk and on the site. Keep the file, with the advice for public code. */
function mergeDuplicates(local, remote) {
  const key = (f) => JSON.stringify([f.type, f.line, path.posix.basename(f.file), f.snippet]);
  const byKey = new Map(local.filter((f) => f.line).map((f) => [key(f), f]));
  const extra = remote.filter((f) => {
    const twin = byKey.get(key(f));
    if (twin) Object.assign(twin, { risk: f.risk, fix: f.fix });
    return !twin;
  });
  return [...local, ...extra];
}

async function scan({ folder, url }) {
  // Windows' "Copy as path" wraps the path in quotes.
  const typed = String(folder || '').trim().replace(/^["']|["']$/g, '');
  const target = String(url || '').trim();
  if (!typed && !target) throw new UserError('Enter a URL or a folder path.');
  const root = typed && await resolveFolder(typed);

  const notes = [];
  const [files, site] = await Promise.all([
    root ? scanFolder(root) : null,
    target ? scanUrl(target).catch((error) => {
      if (!root) throw new UserError(error.message);
      notes.push(`The URL was not scanned. ${error.message}`);
      return null;
    }) : null,
  ]);
  if (files && !files.files) throw new UserError('That folder has no readable text files to scan.');

  const findings = mergeDuplicates(files?.findings || [], site?.findings || [])
    .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  return {
    ...grade(findings), findings,
    mode: files && site ? 'full' : site ? 'url' : 'folder',
    files: files?.files,
    scripts: site?.scripts,
    routes: site?.routes || [],
    framework: site?.framework,
    deployChecks: site?.deployChecks || [],
    notes: [...notes, ...(files?.notes || []), ...(site?.notes || [])],
  };
}

async function explain({ findings }) {
  if (!Array.isArray(findings) || !findings.length) throw new UserError('There are no findings to explain.');
  try {
    return { plan: await gemini.explain(findings) };
  } catch (error) {
    throw new UserError(error.message);
  }
}

const POST_ROUTES = { '/api/scan': scan, '/api/explain': explain };

// ---------- HTTP ----------

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new UserError('That request is too large.');
    chunks.push(chunk);
  }
  try {
    return Object(JSON.parse(Buffer.concat(chunks).toString('utf8')));
  } catch {
    throw new UserError('The request was not valid JSON.');
  }
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

async function handle(req, res) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);

  // Other websites open in the same browser can reach localhost too. Only this page may use the scanner.
  const { host, origin } = req.headers;
  if (!ALLOWED_HOSTS.includes(host) || (origin && !ALLOWED_HOSTS.some((h) => origin === `http://${h}`))) {
    return sendJson(res, 403, { error: `Open VibeCheck at http://localhost:${PORT}.` });
  }

  const route = req.url.split('?')[0];
  if (req.method === 'GET' && Object.hasOwn(PAGES, route)) {
    const [file, type] = PAGES[route];
    res.writeHead(200, { 'Content-Type': type });
    return res.end(await fs.promises.readFile(path.join(__dirname, 'public', file)));
  }
  if (req.method === 'GET' && route === '/api/config') return sendJson(res, 200, { ai: gemini.hasKey() });
  if (req.method === 'POST' && Object.hasOwn(POST_ROUTES, route)) {
    if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return sendJson(res, 415, { error: 'Send JSON.' });
    return sendJson(res, 200, await POST_ROUTES[route](await readJson(req)));
  }
  return sendJson(res, 404, { error: 'Not found.' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((error) => {
    if (!(error instanceof UserError)) console.error(error);
    if (res.headersSent) return res.end();
    sendJson(res, error instanceof UserError ? 400 : 500, { error: error instanceof UserError ? error.message : 'The scan hit an unexpected error. Details are in the terminal.' });
  });
});

server.on('error', (error) => {
  console.error(error.code === 'EADDRINUSE' ? `Port ${PORT} is already in use. Close the other program and try again.` : error.message);
  process.exit(1);
});
server.listen(PORT, HOST, () => console.log(`VibeCheck is running at http://localhost:${PORT}`));

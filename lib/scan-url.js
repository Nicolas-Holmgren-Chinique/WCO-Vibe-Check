'use strict';
// Checks a running site from the outside: what an attacker can see.
// Sends GET requests only, and only to the site's own origin.

const crypto = require('node:crypto');
const { scanBrowserCode, isHtml, parseUrl } = require('./scan-browser-code');

const TIMEOUT_MS = 5000;
const MAX_PAGE_BYTES = 5 * 1024 * 1024;
const EVIL_ORIGIN = 'https://evil.example';

const HEADERS = [
  {
    name: 'Content-Security-Policy', severity: 'medium',
    risk: 'Without it, a script injected into your page runs with nothing to stop it.',
    fix: 'Send a Content-Security-Policy header that only allows scripts from your own site.',
  },
  {
    name: 'X-Frame-Options', severity: 'medium',
    risk: 'Another site can load yours in an invisible frame and trick people into clicking your buttons.',
    fix: 'Send X-Frame-Options: DENY.',
  },
  {
    name: 'X-Content-Type-Options', severity: 'low',
    risk: 'Browsers may guess a file\'s type and run an uploaded file as a script.',
    fix: 'Send X-Content-Type-Options: nosniff.',
  },
  {
    name: 'Referrer-Policy', severity: 'low',
    risk: 'Older browsers may pass your full page addresses, including private links, to other sites.',
    fix: 'Send Referrer-Policy: strict-origin-when-cross-origin.',
  },
  {
    name: 'Permissions-Policy', severity: 'low',
    risk: 'Scripts on your page can ask visitors for the camera, microphone or location even if you never use them.',
    fix: 'Send Permissions-Policy: camera=(), microphone=(), geolocation=().',
  },
];

const ENV_PROBE = {
  severity: 'critical', looksReal: /^\s*(?:export\s+)?\w+\s*=/m,
  risk: 'Anyone can open this address and read every password and key in the file.',
  fix: 'Serve only a dedicated public folder, never the project root, then replace every key in that file.',
};
const GIT_PROBE = {
  severity: 'critical',
  risk: 'Your git folder is public, so anyone can download your full source code and its history.',
  fix: 'Do not deploy the .git folder, or block every path that starts with /.git.',
};
const PROBES = [
  { path: '/.env', ...ENV_PROBE },
  { path: '/.env.local', ...ENV_PROBE },
  { path: '/.env.production', ...ENV_PROBE },
  { path: '/.git/config', looksReal: /^\s*\[\w+/m, ...GIT_PROBE },
  { path: '/.git/HEAD', looksReal: /^(?:ref: |[\da-f]{40})/, ...GIT_PROBE },
  {
    path: '/.DS_Store', severity: 'low', looksReal: /Bud1/,
    risk: 'This macOS file lists the names of files in your folder, including ones you did not link to.',
    fix: 'Delete it from the server and add .DS_Store to .gitignore.',
  },
  {
    path: '/package.json', severity: 'low', looksReal: /^\s*\{/,
    risk: 'It tells attackers which packages you use, so they can look up known holes.',
    fix: 'Serve only a dedicated public folder, never the project root.',
  },
  {
    path: '/config.json', severity: 'medium', looksReal: /^\s*[[{]/,
    risk: 'Anyone can read this settings file and any keys or internal addresses in it.',
    fix: 'If your page needs this file, make sure it holds nothing private. Otherwise stop serving it.',
  },
  {
    path: '/.vscode/settings.json', severity: 'low', looksReal: /^\s*(?:\{|\/[/*])/,
    risk: 'Your editor settings are public and can reveal folder names and tools you use.',
    fix: 'Do not deploy the .vscode folder.',
  },
];

function parseTarget(input) {
  let text = input.trim();
  if (!/^[a-z][a-z\d+.-]*:\/\//i.test(text)) {
    text = (/^(?:localhost|127\.|\[::1\])/i.test(text) ? 'http://' : 'https://') + text;
  }
  const url = parseUrl(text);
  if (!url) throw new Error('That does not look like a web address.');
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('The URL must start with http:// or https://.');
  if (url.username || url.password) throw new Error('Remove the username and password from the URL.');
  url.hash = '';
  return url;
}

const isLocal = (host) => /^(?:localhost|.+\.localhost|127(?:\.\d+){3}|\[::1\])$/i.test(host);

/** Makes the only function that talks to the site. It refuses every address outside the site's own origin. */
function createClient(start) {
  let host = start.hostname;

  /** Downloads up to `budget.left` bytes. Follows redirects on the same origin unless told not to. */
  async function request(url, { headers, budget = { left: MAX_PAGE_BYTES }, follow = true } = {}) {
    const signal = AbortSignal.timeout(TIMEOUT_MS);
    for (let hops = 0; ; hops++) {
      if (url.origin !== start.origin) throw new Error('Blocked a request to another site.');
      const target = new URL(url);
      target.hostname = host;
      const res = await fetch(target, { headers, redirect: 'manual', signal });
      const location = res.status >= 300 && res.status < 400 && res.headers.get('location');
      const next = location ? parseUrl(location, target) : null;
      if (next?.host === target.host) next.hostname = start.hostname;
      if (follow && next?.origin === start.origin && hops < 5) {
        await res.body?.cancel();
        url = next;
        continue;
      }
      const chunks = [];
      let truncated = false;
      for await (const chunk of res.body || []) {
        budget.left -= chunk.length;
        if (budget.left < 0) { truncated = true; break; }
        chunks.push(chunk);
      }
      return { url, status: res.status, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), truncated, redirect: next };
    }
  }

  async function connect() {
    // Node may try only one of IPv4 and IPv6 for "localhost", while dev servers often listen on just the other.
    const hosts = start.hostname === 'localhost' ? ['localhost', '127.0.0.1', '[::1]'] : [start.hostname];
    for (host of hosts) {
      try {
        return await request(start);
      } catch (error) {
        if (host !== hosts.at(-1)) continue;
        const reason = error.name === 'TimeoutError' ? 'it took too long to answer' : error.cause?.code || error.cause?.message || error.message;
        throw new Error(`Could not reach ${start.origin} (${reason}). Is the app running?`);
      }
    }
  }

  return { connect, get: (url, options) => request(url, options).catch(() => null) };
}

function getCookies(headers) {
  if (headers.getSetCookie) return headers.getSetCookie();
  return (headers.get('set-cookie') || '').split(/,(?=\s*[^;,=\s]+=)/).filter(Boolean); // early Node 18
}

function checkHeaders(headers, add) {
  for (const { name, severity, risk, fix } of HEADERS) {
    if (headers.get(name)) continue;
    if (name === 'X-Frame-Options' && /frame-ancestors/i.test(headers.get('content-security-policy') || '')) continue;
    add('Missing security header', severity, `${name} header`, risk, fix);
  }

  const server = headers.get('server');
  if (server && /\d/.test(server)) {
    add('Version leak', 'low', 'Server header', 'It tells attackers which server version you run, so they can look up its known holes.',
      'Turn off the version in your server settings, for example "server_tokens off" in nginx.', `Server: ${server.slice(0, 100)}`);
  }
  const poweredBy = headers.get('x-powered-by');
  if (poweredBy) {
    add('Version leak', 'low', 'X-Powered-By header', 'It tells attackers what your app is built with, so they know which holes to try.',
      'Turn it off: app.disable("x-powered-by") in Express, or poweredByHeader: false in Next.js.', `X-Powered-By: ${poweredBy.slice(0, 100)}`);
  }

  for (const cookie of getCookies(headers)) {
    const name = cookie.split('=')[0].trim();
    const where = `Set-Cookie header (${name})`;
    // Anti-forgery cookies have to be readable by the page's own scripts.
    if (!/;\s*httponly/i.test(cookie) && !/csrf|xsrf/i.test(name)) {
      add('Cookie without HttpOnly', 'medium', where, 'A script injected into your page can steal this cookie and the login it may hold.', 'Add HttpOnly to the cookie.');
    }
    if (!/;\s*samesite/i.test(cookie)) {
      add('Cookie without SameSite', 'medium', where, 'Other sites may be able to send requests to your app as the logged-in visitor.', 'Add SameSite=Lax to the cookie.');
    }
  }
}

async function checkExposedFiles(origin, get, add) {
  // Many apps answer 200 with the same page for any address, so learn what that page looks like first.
  const randomPath = `/vibecheck-${crypto.randomBytes(8).toString('hex')}`;
  const simplify = (body, path) => body.split(path).join('').replace(/\d+/g, '0'); // ignore echoed paths and timestamps
  const missing = await get(new URL(randomPath, origin), { follow: false });
  const fallback = missing && simplify(missing.body, randomPath);

  const results = await Promise.all(PROBES.map((probe) => get(new URL(probe.path, origin), { follow: false })));
  PROBES.forEach(({ path, severity, looksReal, risk, fix }, i) => {
    const res = results[i];
    if (res?.status !== 200 || simplify(res.body, path) === fallback || isHtml(res.body) || !looksReal.test(res.body)) return;
    add('Private file is public', severity, `GET ${path}`, risk, fix);
  });
}

async function checkCors(page, get, add) {
  const res = await get(page, { headers: { Origin: EVIL_ORIGIN } });
  const allowed = res?.headers.get('access-control-allow-origin');
  const credentials = res?.headers.get('access-control-allow-credentials') === 'true';
  const snippet = `Access-Control-Allow-Origin: ${allowed}${credentials ? ', Access-Control-Allow-Credentials: true' : ''}`;
  const fix = 'Allow only your own site\'s address instead of copying whatever the request says.';
  if (allowed === EVIL_ORIGIN) {
    add('CORS trusts any website', credentials ? 'high' : 'medium', 'Access-Control-Allow-Origin header',
      credentials ? 'Any website can read data from your app as the visitor who is logged in.' : 'Any website can read your app\'s responses from a visitor\'s browser.',
      fix, snippet);
  } else if (allowed === '*' && credentials) {
    add('CORS allows every site with logins', 'medium', 'Access-Control-Allow-Origin header',
      'Browsers block this combination today, but it shows your app means to share logged-in data with every website.', fix, snippet);
  }
}

/** Names the framework whose snippet to show first in the Protect tab. */
function detectFramework(headers, html) {
  const poweredBy = headers.get('x-powered-by') || '';
  if (/next\.js/i.test(poweredBy) || /__NEXT_DATA__|__next_f|\/_next\/static\//.test(html)) return 'Next.js';
  if (/express/i.test(poweredBy)) return 'Express'; // also when it serves a Vite build: Express sends the headers
  if (/\/@vite\/client|<script\b[^>]*type="module"[^>]*src="[^"]*\/assets\/[^"]+\.js"/.test(html)) return 'Vite';
  return null;
}

async function scanUrl(input) {
  const start = parseTarget(input);
  const { connect, get } = createClient(start);
  const { url: page, status, headers, body: html, redirect } = await connect();
  const notes = [];
  if (redirect && redirect.origin !== start.origin) {
    const site = (url) => url.hostname.replace(/^www\./, '');
    if (site(redirect) === site(start)) throw new Error(`${start.origin} redirects to ${redirect.origin}. Enter that address instead.`);
    notes.push(`The page redirects to ${redirect.origin}, which was not scanned.`);
  }
  if (status >= 400) notes.push(`${start.origin} answered with status ${status}, so the header results describe an error page.`);

  const findings = [];
  const deployChecks = [];
  const add = (type, severity, file, risk, fix, snippet = '') => findings.push({ type, severity, file, risk, fix, snippet });

  checkHeaders(headers, add);
  const [code] = await Promise.all([
    scanBrowserCode({ html, page, get }),
    checkExposedFiles(start.origin, get, add),
    checkCors(page, get, add),
  ]);

  if (isLocal(start.hostname)) {
    deployChecks.push(
      { name: 'HTTPS', text: 'Localhost does not need it. Your live site does: without it, people on the same network can read passwords and cookies.' },
      { name: 'Strict-Transport-Security (HSTS)', text: 'Once HTTPS works on your live site, send this header so browsers never fall back to plain HTTP.' },
    );
  } else if (start.protocol !== 'https:') {
    add('No HTTPS', 'high', 'HTTPS', 'People on the same network can read and change everything visitors send, including passwords.',
      'Turn on HTTPS with your host and redirect all http:// addresses to https://.');
  } else if (!headers.get('strict-transport-security')) {
    add('Missing security header', 'medium', 'Strict-Transport-Security header', 'A visitor\'s first request can still go over plain HTTP, where it can be intercepted.',
      'Send Strict-Transport-Security: max-age=31536000.');
  }

  return {
    findings: [...code.findings, ...findings],
    deployChecks,
    notes: [...notes, ...code.notes],
    scripts: code.scripts,
    routes: code.routes,
    framework: detectFramework(headers, html),
  };
}

module.exports = { scanUrl };

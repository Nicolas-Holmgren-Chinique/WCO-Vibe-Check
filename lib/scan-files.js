'use strict';
// Walks a project folder and reports secrets, risky code and vulnerable packages.
// Snippets leave this file masked; raw secret values never do.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', '.next', 'build', 'venv', '.venv', '__pycache__']);
const SKIP_FILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml']);
const CODE_FILE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|py|php|rb|go|java|cs|json)$/i;
const ENV_FILE = /^\.env(?:\..+)?$/i;
const ENV_TEMPLATE = /\.(?:example|sample|template|dist|defaults)$/i;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 20000;

// ---------- Secret patterns ----------

const ROTATE = 'Revoke this key with the provider, create a new one, and load it from a .env file that is listed in .gitignore.';

const KEEP_ON_SERVER = 'Revoke this key, then call the service from your own server so the new key never reaches the browser.';

const isServiceRole = (jwt) => {
  try {
    return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString()).role === 'service_role';
  } catch {
    return false;
  }
};

const SECRETS = [
  { name: 'Anthropic API key', re: /(?<![\w-])sk-ant-[\w-]{16,}/g, risk: 'Anyone who sees this code can use your Anthropic account and run up your bill.' },
  { name: 'OpenAI API key', re: /(?<![\w-])sk-(?!ant-)(?=[\w-]*\d)[\w-]{20,}/g, risk: 'Anyone who sees this code can use your OpenAI account and run up your bill.' },
  {
    name: 'Google API key', re: /(?<![\w-])AIza[\w-]{30,}/g, severity: 'high',
    risk: 'Anyone who sees this key can spend your Google quota unless the key is restricted.',
    fix: 'If this is a Firebase web key it may stay public, but restrict it to your domain and APIs in Google Cloud. Otherwise revoke it and use the new one only in server code.',
  },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, risk: 'This identifies an AWS account, and together with its secret half it gives a stranger access to your cloud.' },
  { name: 'Stripe live key', re: /\b[sr]k_live_[A-Za-z0-9]{10,}/g, risk: 'Anyone with this key can issue refunds and read your customers\' payment data.' },
  { name: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}/g, risk: 'Anyone with this token can act as you on GitHub, including reading private code.' },
  { name: 'Supabase service_role key', re: /\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]+/g, accept: isServiceRole, risk: 'This key ignores every row-level security rule, so anyone who has it can read and delete your whole database.' },
  { name: 'Private key', re: /-----BEGIN (?:[A-Z]+ ){0,3}PRIVATE KEY-----(?:\s|\\r|\\n)*[\w+/=:,-]{10,}/g, risk: 'Anyone with this private key can impersonate your server or account.' },
];

const GENERIC_SECRET =
  /(?<![\w$])[\w$-]{0,40}?(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|password|passwd)\\*["'`]?\]?(?:\s*:\s*string)?\s*[:=]\s*(?:[\w.]+\s*(?:\|\||\?\?)\s*)?\\*(["'`])((?:(?!\1)[^\s\\]){6,200})\\*\1/gi;
const CLIENT_VAR =
  /\b((?:NEXT_PUBLIC|VITE)_\w+)["']?[^\S\n]*[:=][^\S\n]*["'`]?([\w+/-][^\s"'`#,;]{7,})/g;

// Placeholders, form-field labels, CSS selectors, paths and references to other variables.
const NOT_A_SECRET =
  /^(?:your|x{4}|placeholder|example|process\.env|import\.meta|https?:|[<[#./*])|\$\{|\{\{|^(?:(?:current|new|confirm)?-?password|string|hidden|required|undefined)$/i;
const PUBLIC_BY_DESIGN = /^(?:pk_|sb_publishable_|phc_|eyJ)/;

const mask = (secret) => secret.slice(0, 4) + '****';

/** Masks everything in a line that could be a secret, including values no rule reports. */
function maskText(text) {
  let out = text;
  for (const { re } of SECRETS) out = out.replace(re, mask);
  return out
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+/g, mask)
    .replace(/(:\/\/[^\s:/@]*:)([^\s@/]+)(?=@)/g, (_, pre, pw) => pre + mask(pw))
    .replace(/([?&][\w-]*(?:key|token|secret|password)=)([^&\s"'`]{5,})/gi, (_, pre, v) => pre + mask(v))
    .replace(/((?:key|secret|pass(?:word|wd)?|pwd|token|credentials?)\\*["'`]?\]?\s*[:=]\s*(?:[\w.]+\s*(?:\|\||\?\?)\s*)?\\*)(["'`])((?:(?!\2).){5,})/gi,
      (_, pre, quote, v) => pre + quote + mask(v))
    .replace(/(["'`])([A-Za-z0-9+/=_-]{32,})\1/g, (_, quote, v) => quote + mask(v) + quote)
    .replace(/(?<![\w-])(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{24,}/g, mask);
}

// ---------- Risky code patterns ----------

const SQL_UPPER = '(?:SELECT\\s[^`;]{1,300}?\\sFROM\\s|INSERT\\s+INTO\\s|UPDATE\\s[^`;]{1,200}?\\sSET\\s|DELETE\\s+FROM\\s)';
// All upper or all lower case, so a label such as "Select a file from " is not treated as SQL.
const SQL = `(?:${SQL_UPPER}|${SQL_UPPER.toLowerCase()})`;
const SQL_RULE = {
  name: 'SQL built from strings', severity: 'high',
  risk: 'A visitor can type SQL into this value and read, change or delete your data.',
  fix: 'Use placeholders and pass the values separately, for example db.query("SELECT * FROM users WHERE id = $1", [id]).',
};

const RISKS = [
  {
    name: 'Use of eval', severity: 'high', re: /(?<![\w.$])(?:(?:window|globalThis)\.)?eval\s*\(/g,
    risk: 'eval runs any text as code, so if user input reaches it an attacker controls your app.',
    fix: 'Remove eval. Use JSON.parse for data, or a lookup table of allowed actions.',
  },
  {
    name: 'dangerouslySetInnerHTML', severity: 'medium', re: /\bdangerouslySetInnerHTML\s*[=:]/g,
    risk: 'If this HTML contains anything a user typed, they can run scripts in other visitors\' browsers.',
    fix: 'Render it as normal text ({value}), or clean the HTML with DOMPurify first.',
  },
  {
    name: 'innerHTML assignment', severity: 'medium', re: /\.innerHTML\s*\+?=(?!=)(?!\s*(["'`])\1)/g,
    risk: 'If this HTML contains anything a user typed, they can run scripts in other visitors\' browsers.',
    fix: 'Use textContent instead, or clean the HTML with DOMPurify first.',
  },
  // A template literal with a tag (sql`...`) is skipped: those libraries escape values for you.
  { ...SQL_RULE, re: new RegExp('(?<![\\w$)\\]])(?<![^=]>)`\\s*' + SQL + '[^`]*?\\$\\{', 'g') },
  {
    ...SQL_RULE,
    re: new RegExp(`(["'])\\s*${SQL}(?:(?!\\1)[^\\n])*\\1\\s*(?:\\+(?:\\s*(["'])(?:(?!\\2)[^\\n])*\\2\\s*\\+)*\\s*[A-Za-z_$(]|%\\s*[\\w(]|\\.format\\()`, 'g'),
  },
  { ...SQL_RULE, re: new RegExp(`\\b[fF]("""|'''|"|')\\s*${SQL}(?:(?!\\1)[\\s\\S]){0,1000}?\\{`, 'g') },
  {
    name: 'CORS open to every site', severity: 'medium',
    re: /\b(?:allow_)?origins?["']?\s*[:=]\s*\[?\s*["'`]\*["'`]|Access-Control-Allow-Origin["'`]?\s*(?:,\s*["']value["']\s*)?[,:=]\s*["'`]?\*|\buse\(\s*cors\(\s*\)/g,
    risk: 'Any website can call your API from a visitor\'s browser and read the response.',
    fix: 'List only your own site, for example cors({ origin: "https://yourapp.com" }).',
  },
  {
    name: 'Debug mode on', severity: 'high', re: /\b(?:debug|DEBUG)\s*=\s*True\b/g,
    risk: 'Debug mode shows strangers your source code and settings, and in Flask can let them run commands.',
    fix: 'Set debug to False in production, or read it from an environment variable that defaults to False.',
  },
];

// ---------- Scanning one file ----------

/**
 * isEnv: a real .env file. isCode: look for risky code patterns too.
 * inBrowser: visitors can download this text. mixed: it may contain library code, as bundles do.
 */
function scanText(text, file, { isEnv, isCode, inBrowser, mixed }) {
  const findings = [];
  const seen = new Set(); // in bundles, report each secret or pattern once
  const taken = []; // ranges already reported, so one value gives one finding

  const add = (index, matched, secret, { name, severity, risk, fix }) => {
    if (mixed && seen.has(secret || name)) return;
    seen.add(secret || name);
    const start = text.lastIndexOf('\n', index - 1) + 1;
    const newline = text.indexOf('\n', index);
    const end = newline === -1 ? text.length : newline;
    // A bundle can be one line of several MB, so mask only the part around the match.
    const left = Math.max(start, index - 4000);
    const right = Math.min(end, index + matched.length + 4000);
    const raw = text.slice(left, right).trim();
    const line = text.slice(0, index).split('\n').length;
    // The cut may have split a secret so that it no longer matches its pattern. Drop the text next to it.
    const masked = maskText(secret ? raw.split(secret).join(mask(secret)) : raw)
      .slice(left > start ? 500 : 0, right < end ? -500 : undefined);
    const focus = masked.indexOf(secret ? mask(secret) : matched.split('\n')[0]);
    const from = masked.length > 200 ? Math.max(0, focus - 60) : 0;
    findings.push({ type: name, severity, file, line, risk, fix, snippet: masked.slice(from, from + 200) });
  };
  const claim = (start, length) => {
    if (taken.some(([s, e]) => start < e && start + length > s)) return false;
    taken.push([start, start + length]);
    return true;
  };

  for (const m of text.matchAll(CLIENT_VAR)) {
    const [whole, name, value] = m;
    if (NOT_A_SECRET.test(value)) continue;
    const known = SECRETS.find((s) => s.name !== 'Google API key' && (value.match(s.re) || []).some((v) => !s.accept || s.accept(v)));
    let severity;
    if (known) severity = 'critical';
    else if (PUBLIC_BY_DESIGN.test(value)) continue;
    else if (/SECRET|PASSWORD|PRIVATE|SERVICE_ROLE/i.test(name)) severity = 'high';
    else if (/API_?KEY|TOKEN/i.test(name)) severity = 'medium';
    else continue;
    const at = m.index + whole.lastIndexOf(value);
    if (!claim(at, value.length)) continue;
    add(at, value, value, {
      name: 'Secret in a browser-visible variable', severity,
      risk: severity === 'medium'
        ? `${name} is copied into the code every visitor downloads, so this key is public.`
        : `${name} is copied into the code every visitor downloads, so anyone can read this secret.`,
      fix: severity === 'medium'
        ? 'Check that this key is meant to be public. If not, revoke it, drop the prefix, and use the new key only in server code.'
        : 'Revoke the key, rename the variable without the NEXT_PUBLIC_ or VITE_ prefix, and use it only in server code.',
    });
  }

  // A real .env file is the right place for secrets. Whether git ignores it is checked separately.
  if (!isEnv) {
    for (const rule of SECRETS) {
      for (const m of text.matchAll(rule.re)) {
        if ((rule.accept && !rule.accept(m[0])) || !claim(m.index, m[0].length)) continue;
        add(m.index, m[0], m[0], {
          severity: 'critical', fix: inBrowser ? KEEP_ON_SERVER : ROTATE, ...rule,
          ...(inBrowser && rule.severity && { severity: 'medium' }), // Google keys are often public on purpose
          name: `${rule.name} in code`,
        });
      }
    }
    for (const m of text.matchAll(GENERIC_SECRET)) {
      const value = m[2];
      const at = m.index + m[0].lastIndexOf(value);
      if (NOT_A_SECRET.test(value) || (inBrowser && PUBLIC_BY_DESIGN.test(value))) continue;
      if (mixed && !/\d/.test(value)) continue; // labels and error names such as "wrong-password"
      if (!claim(at, value.length)) continue;
      const maybePublic = inBrowser && !/secret|passw/i.test(m[0].slice(0, m[0].lastIndexOf(value)));
      add(at, value, value, {
        name: 'Hardcoded password or key', severity: maybePublic ? 'medium' : 'high',
        risk: inBrowser
          ? 'Every visitor downloads this code, so anyone can read and use this password or key.'
          : 'Anyone who can see this code, including everyone with access to the repo, can use this password or key.',
        fix: maybePublic ? `Check that this key is meant to be public. If not: ${KEEP_ON_SERVER}`
          : inBrowser ? KEEP_ON_SERVER
            : 'Change the password or key, then read the new one from a .env file that is listed in .gitignore.',
      });
    }
  }

  if (isCode) {
    for (const rule of RISKS) {
      for (const m of text.matchAll(rule.re)) {
        const lineStart = text.lastIndexOf('\n', m.index - 1) + 1;
        const before = text.slice(lineStart, m.index + 4);
        if (/^\s*(?:\/\/|#|\*|\/\*|<!--)/.test(before) && !before.includes('*/')) continue; // commented out
        add(m.index, m[0], null, mixed
          ? { ...rule, severity: 'low', fix: `This may be library code, which is usually fine. If it is yours: ${rule.fix}` }
          : rule);
      }
    }
  }
  return findings;
}

// ---------- .gitignore ----------

function parseGitignore(dir) {
  let text;
  try {
    text = fs.readFileSync(path.join(dir, '.gitignore'), 'utf8');
  } catch {
    return [];
  }
  return text.replace(/^\uFEFF/, '').split(/\r?\n/).flatMap((raw) => {
    let glob = raw.trimEnd();
    if (!glob || glob.startsWith('#')) return [];
    const negated = glob.startsWith('!');
    if (negated) glob = glob.slice(1);
    const dirOnly = glob.endsWith('/');
    if (dirOnly) glob = glob.slice(0, -1);
    const anchored = glob.includes('/');
    const source = glob.replace(/^\//, '').replace(/\*\*\/|\*\*|\*|\?|\\.|[.+^${}()|]/g, (t) => {
      if (t === '**/') return '(?:.*/)?';
      if (t === '**') return '.*';
      if (t === '*') return '[^/]*';
      if (t === '?') return '[^/]';
      return t.length === 2 ? t : '\\' + t;
    });
    try {
      return [{ negated, dirOnly, re: new RegExp(`^${anchored ? '' : '(?:.*/)?'}${source}$`) }];
    } catch {
      return [];
    }
  });
}

/** Returns a function telling whether git would ignore a file, honouring parent and nested .gitignore files. */
function gitignoreChecker(root) {
  let top = root;
  for (let dir = root; ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, '.git'))) { top = dir; break; }
    if (path.dirname(dir) === dir) break;
  }
  const cache = new Map();
  const rulesFor = (dir) => cache.get(dir) || (cache.set(dir, parseGitignore(dir)), cache.get(dir));

  return (file) => {
    const parts = path.relative(top, file).split(path.sep);
    for (let depth = 1; depth <= parts.length; depth++) {
      const isDir = depth < parts.length;
      let ignored = false;
      for (let i = 0; i < depth; i++) {
        const relative = parts.slice(i, depth).join('/');
        for (const rule of rulesFor(path.join(top, ...parts.slice(0, i)))) {
          if ((isDir || !rule.dirOnly) && rule.re.test(relative)) ignored = !rule.negated;
        }
      }
      if (ignored) return true;
    }
    return false;
  };
}

// ---------- npm audit ----------

function findNpmCli() {
  const bin = path.dirname(process.execPath);
  const candidates = [path.join(bin, 'node_modules'), path.join(bin, '..', 'lib', 'node_modules')];
  if (process.env.APPDATA) candidates.push(path.join(process.env.APPDATA, 'npm', 'node_modules'));
  return candidates.map((dir) => path.join(dir, 'npm', 'bin', 'npm-cli.js')).find((file) => fs.existsSync(file));
}

async function npmAudit(lockFile, relativeLock) {
  const cli = findNpmCli();
  if (!cli) throw new Error('npm was not found next to Node.js');
  // Audit a copy in an empty folder. Running npm inside the scanned project would load its .npmrc,
  // and on Windows could even start an "npm.cmd" planted there.
  const temp = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'vibecheck-'));
  try {
    await fs.promises.copyFile(lockFile, path.join(temp, 'package-lock.json'));
    await fs.promises.copyFile(path.join(path.dirname(lockFile), 'package.json'), path.join(temp, 'package.json'));
    const stdout = await new Promise((resolve) => {
      // npm audit exits with 1 when it finds something, so the output matters and the exit code does not.
      execFile(process.execPath, [cli, 'audit', '--json'], { cwd: temp, timeout: 60000, maxBuffer: 64 * 1024 * 1024, windowsHide: true },
        (_error, out) => resolve(out));
    });
    let report;
    try { report = JSON.parse(stdout); } catch { throw new Error('npm gave no report (are you offline?)'); }
    if (!report.vulnerabilities) throw new Error(report.error?.summary || report.message || 'npm gave no report (are you offline?)');

    return ['critical', 'high'].flatMap((severity) => {
      const names = Object.values(report.vulnerabilities).filter((v) => v.severity === severity).map((v) => v.name);
      if (!names.length) return [];
      const list = names.slice(0, 5).join(', ') + (names.length > 5 ? ` and ${names.length - 5} more` : '');
      return [{
        type: 'Vulnerable npm packages', severity, file: relativeLock,
        risk: `${names.length} installed ${names.length === 1 ? 'package has' : 'packages have'} publicly known ${severity} security holes: ${list}.`,
        fix: 'Run "npm audit fix", then test your app. Update anything it could not fix by hand.',
        snippet: '',
      }];
    });
  } finally {
    await fs.promises.rm(temp, { recursive: true, force: true }).catch(() => {});
  }
}

// ---------- Whole folder ----------

function decode(buffer) {
  if (buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.toString('utf16le', 2); // PowerShell's ">" writes UTF-16
  return buffer.includes(0) ? null : buffer.toString('utf8');
}

async function scanFolder(root) {
  const findings = [];
  const notes = [];
  const locks = [];
  const isIgnored = gitignoreChecker(root);
  const queue = [root];
  let files = 0;
  let tooBig = 0;
  let unreadable = 0;

  walk: while (queue.length) {
    const dir = queue.pop();
    let entries;
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      unreadable++;
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) queue.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const relative = path.relative(root, full).split(path.sep).join('/');
      if (entry.name === 'package-lock.json') locks.push([full, relative]);
      if (SKIP_FILES.has(entry.name)) continue;
      if (files >= MAX_FILES) {
        notes.push(`Stopped after ${MAX_FILES} files. Scan a smaller folder to cover the rest.`);
        break walk;
      }

      let text;
      try {
        if ((await fs.promises.stat(full)).size > MAX_FILE_BYTES) { tooBig++; continue; }
        text = decode(await fs.promises.readFile(full));
      } catch {
        unreadable++;
        continue;
      }
      if (text === null) continue; // binary
      files++;

      const isEnv = ENV_FILE.test(entry.name) && !ENV_TEMPLATE.test(entry.name);
      if (isEnv && !isIgnored(full)) {
        findings.push({
          type: '.env file not ignored by git', severity: 'high', file: relative,
          risk: 'Your next commit can publish every password and key in this file.',
          fix: 'Add a line with .env* to .gitignore. If the file was ever committed, run "git rm --cached" on it and replace every key inside.',
          snippet: '',
        });
      }
      findings.push(...scanText(text, relative, { isEnv, isCode: CODE_FILE.test(entry.name) && !/\.min\.js$/i.test(entry.name) }));
    }
  }

  const audits = await Promise.allSettled(locks.map(([full, relative]) => npmAudit(full, relative)));
  audits.forEach((result, i) => {
    if (result.status === 'fulfilled') findings.push(...result.value);
    else notes.push(`npm audit did not run for ${locks[i][1]}: ${result.reason.message}`);
  });
  if (tooBig) notes.push(`Skipped ${tooBig} ${tooBig === 1 ? 'file' : 'files'} larger than 1 MB.`);
  if (unreadable) notes.push(`Could not read ${unreadable} ${unreadable === 1 ? 'item' : 'items'}.`);
  return { findings, notes, files };
}

module.exports = { scanFolder, scanText, maskText, gitignoreChecker, CODE_FILE };

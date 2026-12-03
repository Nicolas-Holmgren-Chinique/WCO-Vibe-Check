'use strict';
// Scans the code a site sends to every visitor: scripts, inline data and source maps.

const { scanText, maskText, CODE_FILE } = require('./scan-files');

const MB = 1024 * 1024;
const MAX_FILES = 60;
const MAX_JS_BYTES = 10 * MB;
const MAX_MAP_BYTES = 50 * MB;
const MAX_ROUTES = 200;

const isHtml = (body) => /^﻿?\s*</.test(body);

function attribute(tag, name) {
  const match = tag.match(new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return match ? (match[1] ?? match[2] ?? match[3]).replace(/&amp;/g, '&') : null;
}

function parseUrl(text, base) {
  try { return new URL(text, base); } catch { return null; }
}

/** Finds the page's same-origin JavaScript files and its inline scripts. */
function collect(html, page) {
  const base = parseUrl(attribute(html.match(/<base\b[^>]*>/i)?.[0] || '', 'href') || '', page) || page;
  const files = new Map();
  const inline = [];
  const addFile = (src) => {
    const url = parseUrl(src, base);
    if (url?.origin !== page.origin) return;
    url.hash = '';
    files.set(url.href, url);
  };
  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    const [whole, attributes, text] = match;
    const src = attribute(attributes, 'src');
    if (src !== null) {
      addFile(src);
    } else if (text.trim()) {
      const start = match.index + whole.indexOf('>') + 1;
      inline.push({
        text,
        name: attribute(attributes, 'id') === '__NEXT_DATA__' ? '__NEXT_DATA__' : 'inline script',
        isData: /json/i.test(attribute(attributes, 'type') || '') || text.includes('__next_f'),
        linesBefore: html.slice(0, start).split('\n').length - 1,
      });
    }
  }
  for (const [tag] of html.matchAll(/<link\b[^>]*>/gi)) {
    if (/^modulepreload$/i.test(attribute(tag, 'rel') || '') && attribute(tag, 'href')) addFile(attribute(tag, 'href'));
  }
  return { files: [...files.values()], inline };
}

async function inBatches(items, size, run) {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(run));
}

/** Returns the text of a file's source map, or null when it has none that visitors can read. */
async function fetchMap({ url, body }, get, budget) {
  const comment = [...body.matchAll(/\/\/[#@]\s*sourceMappingURL=([^\s'"`]+)/g)].pop()?.[1];
  if (comment?.startsWith('data:')) {
    const [, encoding, data] = comment.match(/^data:([^,]*),(.*)$/) || [];
    try {
      return /;base64$/i.test(encoding) ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data);
    } catch {
      return null;
    }
  }
  const candidates = new Map([comment, `${url.pathname}.map`].flatMap((text) => {
    const map = text && parseUrl(text, url);
    return map && map.origin === url.origin ? [[map.href, map]] : [];
  }));
  for (const map of candidates.values()) {
    const res = await get(map, { budget });
    // Checking the content avoids mistaking a catch-all home page for a map.
    if (res?.status === 200 && /^\s*(?:\)\]\}'[^\n]*\n)?\{[\s\S]{0,500}?"(?:version|sources|sections|mappings)"/.test(res.body)) return res.body;
  }
  return null;
}

/** Lists the original files stored inside a source map. */
function readSources(mapText) {
  let map;
  try { map = JSON.parse(mapText.replace(/^\s*\)\]\}'[^\n]*\n/, '')); } catch { return []; }
  const parts = Array.isArray(map.sections) ? map.sections.map((section) => section.map || {}) : [map];
  return parts.flatMap(({ sources = [], sourcesContent = [] }) => sources.flatMap((source, i) =>
    typeof sourcesContent?.[i] === 'string'
      ? [{ path: String(source).split('?')[0].replace(/^(?:\.\.?\/)+/, ''), text: sourcesContent[i] }]
      : []));
}

function findRoutes(text, origin, routes) {
  const add = (host, route) => {
    if (host && host !== origin) return;
    routes.add(maskText(route.replace(/\$\{[^}]*\}?/g, '{value}')).slice(0, 200));
  };
  for (const m of text.matchAll(/["'`](https?:\/\/[^/"'`\s]+)?(\/api\/[^"'`\s?#\\]{0,300})/g)) add(m[1], m[2]);
  for (const m of text.matchAll(/\b(?:fetch|axios(?:\.\w+)?)\(\s*["'`](https?:\/\/[^/"'`\s]+)?(\/(?!\/)[^"'`\s?#\\]{1,300})/g)) add(m[1], m[2]);
}

async function scanBrowserCode({ html, page, get }) {
  const { files, inline } = collect(html, page);
  const findings = [];
  const notes = [];
  const routes = new Set();
  const pageName = page.origin + page.pathname;

  for (const script of inline) {
    const found = scanText(script.text, `${pageName} (${script.name})`, { inBrowser: true, isCode: !script.isData, mixed: script.isData });
    findings.push(...found.map((f) => ({ ...f, line: f.line + script.linesBefore })));
    findRoutes(script.text, page.origin, routes);
  }

  const scripts = [];
  const jsBudget = { left: MAX_JS_BYTES };
  let failed = 0;
  await inBatches(files.slice(0, MAX_FILES), 8, async (url) => {
    const res = await get(url, { budget: jsBudget });
    if (res?.status === 200 && !res.truncated && !isHtml(res.body)) scripts.push({ url, body: res.body });
    else if (!res?.truncated) failed++;
  });
  if (files.length > MAX_FILES || jsBudget.left <= 0) notes.push(`Checked ${scripts.length} of ${files.length} JavaScript files. The limit is ${MAX_FILES} files or 10 MB.`);
  if (failed) notes.push(`Could not download ${failed} JavaScript ${failed === 1 ? 'file' : 'files'}.`);

  const mapBudget = { left: MAX_MAP_BYTES };
  const mapped = [];
  const unreadable = [];
  const scanned = new Set(); // bundles often repeat the same source file
  await inBatches(scripts, 4, async (script) => {
    const name = script.url.origin + script.url.pathname;
    const mapText = await fetchMap(script, get, mapBudget);
    const sources = mapText ? readSources(mapText) : [];
    if (mapText) mapped.push(name);
    if (mapText && !sources.length) unreadable.push(name);

    const minified = /[^\n]{300}/.test(script.body);
    findings.push(...scanText(script.body, name, {
      inBrowser: true,
      isCode: !sources.length, // the original files below show the same code with exact lines
      mixed: minified || /\/node_modules\/|\/@|\.min\./.test(script.url.pathname),
    }));
    findRoutes(script.body, page.origin, routes);

    for (const { path, text } of sources) {
      const key = `${path}\n${text}`;
      if (scanned.has(key)) continue;
      scanned.add(key);
      const isLibrary = /(?:^|\/)node_modules\//.test(path);
      findings.push(...scanText(text, path, { inBrowser: true, isCode: !isLibrary && CODE_FILE.test(path), mixed: isLibrary }));
      if (!isLibrary) findRoutes(text, page.origin, routes);
    }
  });
  if (mapped.length) {
    findings.push({
      type: 'Source maps exposed', severity: 'medium',
      file: mapped[0] + (mapped.length > 1 ? ` and ${mapped.length - 1} more` : ''),
      risk: 'Anyone can read your original source code, including comments and file names.',
      fix: 'Turn off source maps in your production build, or do not upload .map files.',
      snippet: '',
    });
  }
  if (unreadable.length) notes.push(`${unreadable.length} source ${unreadable.length === 1 ? 'map' : 'maps'} held no readable source code or went over the size limit.`);

  return { findings, notes, scripts: scripts.length + inline.length, routes: [...routes].sort().slice(0, MAX_ROUTES) };
}

module.exports = { scanBrowserCode, isHtml, parseUrl };

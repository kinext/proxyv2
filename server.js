'use strict';

const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cheerio = require('cheerio');
const dns = require('node:dns').promises;
const net = require('node:net');
const { URL } = require('node:url');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const PORT = parsePositiveInt(process.env.PORT, 3000, 1, 65535);
const APP_NAME = cleanText(process.env.APP_NAME || 'Privacy Reader').slice(0, 60);
const MAX_RESPONSE_BYTES = parsePositiveInt(process.env.MAX_RESPONSE_BYTES, 2_000_000, 100_000, 5_000_000);
const FETCH_TIMEOUT_MS = parsePositiveInt(process.env.FETCH_TIMEOUT_MS, 12_000, 2_000, 30_000);
const RATE_LIMIT_WINDOW_MS = parsePositiveInt(process.env.RATE_LIMIT_WINDOW_MS, 60_000, 10_000, 3_600_000);
const RATE_LIMIT_MAX = parsePositiveInt(process.env.RATE_LIMIT_MAX, 60, 5, 1000);
const MAX_REDIRECTS = 4;

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      scriptSrc: ["'none'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'self'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.urlencoded({ extended: false, limit: '12kb' }));
app.use(express.json({ limit: '12kb' }));
app.use(rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  limit: RATE_LIMIT_MAX,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again shortly.' }
}));

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: APP_NAME });
});

app.get('/', (_req, res) => {
  res.type('html').send(renderHome());
});

app.get('/search', async (req, res) => {
  const query = cleanText(String(req.query.q || '')).slice(0, 300);
  if (!query) return res.redirect('/');

  try {
    const endpoint = new URL('https://api.duckduckgo.com/');
    endpoint.searchParams.set('q', query);
    endpoint.searchParams.set('format', 'json');
    endpoint.searchParams.set('no_html', '1');
    endpoint.searchParams.set('no_redirect', '1');
    endpoint.searchParams.set('skip_disambig', '0');

    const response = await fetchWithLimits(endpoint, {
      accept: 'application/json'
    });

    const payload = JSON.parse(response.body.toString('utf8'));
    res.type('html').send(renderSearch(query, payload));
  } catch (error) {
    res.status(502).type('html').send(renderError('Search temporarily unavailable', publicError(error)));
  }
});

app.get('/browse', async (req, res) => {
  const rawUrl = String(req.query.url || '').trim();
  if (!rawUrl) return res.redirect('/');

  try {
    const target = normalizeUserUrl(rawUrl);
    const response = await fetchWithLimits(target, {
      accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1'
    });

    const contentType = response.contentType.toLowerCase();
    if (contentType.includes('text/plain')) {
      const text = response.body.toString(detectCharset(contentType));
      return res.type('html').send(renderPlainText(response.finalUrl, text));
    }

    if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
      throw new PublicError('Only HTML and plain-text pages are supported. Downloads, video, audio, and binary files are blocked.');
    }

    const html = response.body.toString(detectCharset(contentType));
    const sanitized = sanitizeHtml(html, response.finalUrl);
    res.type('html').send(renderReader(response.finalUrl, sanitized));
  } catch (error) {
    const status = error instanceof PublicError ? 400 : 502;
    res.status(status).type('html').send(renderError('Unable to open this page', publicError(error)));
  }
});

app.use((_req, res) => {
  res.status(404).type('html').send(renderError('Page not found', 'The requested route does not exist.'));
});

app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).type('html').send(renderError('Unexpected server error', 'The request could not be completed.'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`${APP_NAME} listening on port ${PORT}`);
});

class PublicError extends Error {}

function parsePositiveInt(value, fallback, min, max) {
  const parsed = Number.parseInt(String(value ?? ''), 10);
  return Number.isFinite(parsed) && parsed >= min && parsed <= max ? parsed : fallback;
}

function normalizeUserUrl(input) {
  const candidate = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(input) ? input : `https://${input}`;
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new PublicError('Enter a valid public web address.');
  }

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new PublicError('Only http:// and https:// addresses are allowed.');
  }
  if (url.username || url.password) {
    throw new PublicError('URLs containing usernames or passwords are blocked.');
  }
  url.hash = '';
  return url;
}

async function assertPublicDestination(url) {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
    throw new PublicError('Local and private network addresses are blocked.');
  }

  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) throw new PublicError('Local and private network addresses are blocked.');
    return;
  }

  let records;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new PublicError('The host name could not be resolved.');
  }

  if (!records.length || records.some((record) => isPrivateIp(record.address))) {
    throw new PublicError('Local and private network addresses are blocked.');
  }
}

function isPrivateIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    return a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224;
  }
  if (family === 6) {
    const normalized = ip.toLowerCase().split('%')[0];
    return normalized === '::' || normalized === '::1' ||
      normalized.startsWith('fc') || normalized.startsWith('fd') ||
      normalized.startsWith('fe8') || normalized.startsWith('fe9') ||
      normalized.startsWith('fea') || normalized.startsWith('feb') ||
      normalized.startsWith('ff') || normalized.startsWith('::ffff:127.') ||
      normalized.startsWith('::ffff:10.') || normalized.startsWith('::ffff:192.168.') ||
      normalized.startsWith('::ffff:169.254.');
  }
  return true;
}

async function fetchWithLimits(initialUrl, options = {}) {
  let current = new URL(initialUrl);

  for (let redirectCount = 0; redirectCount <= MAX_REDIRECTS; redirectCount += 1) {
    await assertPublicDestination(current);

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    let response;
    try {
      response = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'accept': options.accept || 'text/html,*/*;q=0.1',
          'accept-language': 'en-US,en;q=0.8',
          'user-agent': `${APP_NAME.replace(/[^a-zA-Z0-9_-]/g, '-')}/1.0 (read-only web reader)`,
          'cache-control': 'no-cache'
        }
      });
    } catch (error) {
      if (error.name === 'AbortError') throw new PublicError('The destination took too long to respond.');
      throw new PublicError('The destination could not be reached.');
    } finally {
      clearTimeout(timeout);
    }

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new PublicError('The destination returned an invalid redirect.');
      if (redirectCount === MAX_REDIRECTS) throw new PublicError('The destination redirected too many times.');
      current = normalizeUserUrl(new URL(location, current).toString());
      continue;
    }

    if (!response.ok) {
      throw new PublicError(`The destination returned HTTP ${response.status}.`);
    }

    const declaredLength = Number(response.headers.get('content-length') || 0);
    if (declaredLength > MAX_RESPONSE_BYTES) {
      throw new PublicError('The page is too large for the reader.');
    }

    const reader = response.body?.getReader();
    if (!reader) throw new PublicError('The destination returned no readable content.');

    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new PublicError('The page is too large for the reader.');
      }
      chunks.push(Buffer.from(value));
    }

    return {
      body: Buffer.concat(chunks),
      contentType: response.headers.get('content-type') || 'application/octet-stream',
      finalUrl: current
    };
  }

  throw new PublicError('Unable to complete the request.');
}

function sanitizeHtml(source, baseUrl) {
  const $ = cheerio.load(source, { decodeEntities: true });

  $('script, style, link, meta, base, iframe, frame, frameset, object, embed, applet, canvas, svg, video, audio, source, track, form, input, button, select, option, textarea, noscript, template').remove();
  $('img, picture').remove();

  $('*').each((_index, element) => {
    const attrs = Object.keys(element.attribs || {});
    for (const attr of attrs) {
      const lower = attr.toLowerCase();
      if (lower.startsWith('on') || ['style', 'src', 'srcset', 'integrity', 'nonce', 'ping', 'download', 'target', 'rel', 'referrerpolicy'].includes(lower)) {
        $(element).removeAttr(attr);
      }
    }
  });

  $('a[href]').each((_index, element) => {
    const raw = $(element).attr('href');
    try {
      const absolute = new URL(raw, baseUrl);
      if (!['http:', 'https:'].includes(absolute.protocol) || absolute.username || absolute.password) {
        $(element).removeAttr('href');
        return;
      }
      absolute.hash = '';
      $(element).attr('href', `/browse?url=${encodeURIComponent(absolute.toString())}`);
      $(element).attr('rel', 'nofollow noreferrer');
    } catch {
      $(element).removeAttr('href');
    }
  });

  const title = cleanText($('title').first().text()) || new URL(baseUrl).hostname;
  const main = $('main').first();
  const article = $('article').first();
  let content = article.length ? article.html() : main.length ? main.html() : $('body').html();
  content = content || '<p>No readable text was found on this page.</p>';

  return { title, content };
}

function flattenTopics(topics, output = []) {
  for (const item of Array.isArray(topics) ? topics : []) {
    if (Array.isArray(item.Topics)) flattenTopics(item.Topics, output);
    else if (item && item.Text) output.push({ text: cleanText(item.Text), url: safeHttpUrl(item.FirstURL) });
    if (output.length >= 12) break;
  }
  return output;
}

function safeHttpUrl(value) {
  try {
    const url = new URL(String(value || ''));
    return ['http:', 'https:'].includes(url.protocol) ? url.toString() : '';
  } catch {
    return '';
  }
}

function detectCharset(contentType) {
  const match = /charset\s*=\s*([^;]+)/i.exec(contentType);
  const charset = (match?.[1] || 'utf-8').trim().toLowerCase();
  return ['utf-8', 'utf8', 'us-ascii', 'ascii', 'latin1', 'iso-8859-1'].includes(charset) ? charset.replace('iso-8859-1', 'latin1') : 'utf-8';
}

function cleanText(value) {
  return String(value ?? '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function publicError(error) {
  if (error instanceof PublicError) return error.message;
  console.error(error);
  return 'The request could not be completed safely.';
}

function layout(title, body, extraCss = '') {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${escapeHtml(title)} · ${escapeHtml(APP_NAME)}</title>
<style>
:root{color-scheme:dark;--bg:#090b12;--panel:rgba(20,24,38,.78);--line:rgba(255,255,255,.10);--text:#f5f7ff;--muted:#a9b0c6;--accent:#8b7cff;--accent2:#38d9c5;--danger:#ff7794}*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:var(--text);background:radial-gradient(circle at 20% 10%,rgba(139,124,255,.22),transparent 32rem),radial-gradient(circle at 90% 20%,rgba(56,217,197,.14),transparent 28rem),var(--bg);line-height:1.6}a{color:#b9b0ff}header{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;padding:16px clamp(18px,4vw,48px);border-bottom:1px solid var(--line);background:rgba(9,11,18,.78);backdrop-filter:blur(16px)}.brand{font-weight:800;letter-spacing:-.03em;color:white;text-decoration:none}.badge{font-size:.72rem;padding:4px 9px;border:1px solid var(--line);border-radius:999px;color:var(--muted)}main{width:min(1100px,calc(100% - 32px));margin:0 auto;padding:56px 0 80px}.hero{text-align:center;padding:56px 0 36px}.hero h1{font-size:clamp(2.5rem,8vw,5.7rem);line-height:.95;margin:0;letter-spacing:-.065em}.gradient{background:linear-gradient(120deg,#fff 20%,#a99cff 55%,#52e6d4);-webkit-background-clip:text;background-clip:text;color:transparent}.hero p{max-width:720px;margin:24px auto;color:var(--muted);font-size:1.08rem}.panel{border:1px solid var(--line);border-radius:24px;background:var(--panel);box-shadow:0 24px 80px rgba(0,0,0,.28);backdrop-filter:blur(20px)}.searchbox{padding:18px;display:flex;gap:12px}.searchbox input{flex:1;min-width:0;border:1px solid var(--line);background:rgba(255,255,255,.055);color:white;padding:15px 16px;border-radius:14px;font:inherit;outline:none}.searchbox input:focus{border-color:rgba(139,124,255,.75);box-shadow:0 0 0 4px rgba(139,124,255,.12)}button,.button{border:0;border-radius:14px;padding:14px 20px;font:inherit;font-weight:750;cursor:pointer;text-decoration:none;color:#090b12;background:linear-gradient(135deg,#b2a8ff,#54e3d3);display:inline-flex;align-items:center;justify-content:center}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:22px}.card{padding:22px;border:1px solid var(--line);border-radius:20px;background:rgba(255,255,255,.035)}.card h3{margin:0 0 8px}.card p{color:var(--muted);margin:0}.notice{margin-top:22px;padding:16px 18px;border:1px solid var(--line);border-radius:16px;color:var(--muted);background:rgba(255,255,255,.025)}.toolbar{display:flex;gap:10px;align-items:center;justify-content:space-between;margin-bottom:18px}.url{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted);font-size:.88rem}.reader{padding:clamp(22px,5vw,56px);font-family:Georgia,"Times New Roman",serif;font-size:1.08rem}.reader h1,.reader h2,.reader h3{font-family:Inter,ui-sans-serif,system-ui,sans-serif;line-height:1.16;letter-spacing:-.025em}.reader pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#05070b;padding:16px;border-radius:12px}.reader code{overflow-wrap:anywhere}.reader table{display:block;overflow:auto;border-collapse:collapse}.reader td,.reader th{border:1px solid var(--line);padding:8px}.reader blockquote{border-left:3px solid var(--accent);margin-left:0;padding-left:18px;color:var(--muted)}.result{padding:20px 22px;border-bottom:1px solid var(--line)}.result:last-child{border-bottom:0}.result h3{margin:0 0 5px}.muted{color:var(--muted)}.error{border-color:rgba(255,119,148,.28)}@media(max-width:760px){.grid{grid-template-columns:1fr}.searchbox{flex-direction:column}.toolbar{align-items:flex-start;flex-direction:column}.button,button{width:100%}}${extraCss}
</style>
</head>
<body>
<header><a class="brand" href="/">◈ ${escapeHtml(APP_NAME)}</a><span class="badge">read-only • no cookies forwarded</span></header>
<main>${body}</main>
</body>
</html>`;
}

function renderHome() {
  return layout('Home', `
<section class="hero"><h1>Browse with less<br><span class="gradient">tracking noise.</span></h1><p>Open a public webpage through a stripped-down, read-only server-side reader, or request a keyless DuckDuckGo Instant Answer.</p></section>
<section class="panel">
<form class="searchbox" action="/browse" method="get"><input name="url" aria-label="Web address" placeholder="https://example.com/article" autocomplete="url" required><button type="submit">Open page</button></form>
</section>
<section class="panel" style="margin-top:16px">
<form class="searchbox" action="/search" method="get"><input name="q" aria-label="Search query" placeholder="Search a topic" maxlength="300" required><button type="submit">Search</button></form>
</section>
<div class="grid"><div class="card"><h3>Active content removed</h3><p>Scripts, forms, embeds, trackers, images, media, and page cookies are not passed through.</p></div><div class="card"><h3>SSRF protection</h3><p>Localhost, private networks, metadata endpoints, unsafe protocols, and unsafe redirects are blocked.</p></div><div class="card"><h3>Honest privacy model</h3><p>The destination sees the hosting server, not the visitor, but this is not a VPN, Tor, or anonymity guarantee.</p></div></div>
<div class="notice">DuckDuckGo Instant Answers are keyless and cover summaries, definitions, and related topics—not the complete DuckDuckGo search index.</div>`);
}

function renderSearch(query, payload) {
  const topics = flattenTopics(payload.RelatedTopics);
  const abstract = cleanText(payload.AbstractText || payload.Answer || payload.Definition || '');
  const heading = cleanText(payload.Heading || query);
  const sourceUrl = safeHttpUrl(payload.AbstractURL || payload.DefinitionURL || '');
  const directSearch = `https://duckduckgo.com/?q=${encodeURIComponent(query)}`;

  const results = [
    abstract ? `<div class="result"><h3>${escapeHtml(heading)}</h3><p>${escapeHtml(abstract)}</p>${sourceUrl ? `<p><a href="/browse?url=${encodeURIComponent(sourceUrl)}">Read source safely</a></p>` : ''}</div>` : '',
    ...topics.map((item) => `<div class="result"><h3>${escapeHtml(item.text.slice(0, 120))}</h3><p>${escapeHtml(item.text)}</p>${item.url ? `<p><a href="/browse?url=${encodeURIComponent(item.url)}">Open related page</a></p>` : ''}</div>`)
  ].filter(Boolean).join('');

  return layout(`Search: ${query}`, `
<div class="toolbar"><div><h1 style="margin:0">Search</h1><div class="muted">${escapeHtml(query)}</div></div><a class="button" href="${escapeHtml(directSearch)}" rel="noreferrer">Full results on DuckDuckGo</a></div>
<section class="panel">${results || `<div class="result"><h3>No Instant Answer found</h3><p class="muted">DuckDuckGo's free endpoint does not return normal organic results. Use the full-results button above.</p></div>`}</section>`);
}

function renderReader(url, sanitized) {
  return layout(sanitized.title, `
<div class="toolbar"><div style="min-width:0"><h1 style="margin:0 0 4px">${escapeHtml(sanitized.title)}</h1><div class="url">${escapeHtml(url.toString())}</div></div><a class="button" href="/">New request</a></div>
<article class="panel reader">${sanitized.content}</article>
<div class="notice">This is a sanitized reading view. Interactive features, logins, forms, downloads, scripts, images, video, and audio are intentionally unavailable.</div>`);
}

function renderPlainText(url, text) {
  return layout('Plain text', `<div class="toolbar"><div><h1 style="margin:0">Plain-text page</h1><div class="url">${escapeHtml(url.toString())}</div></div><a class="button" href="/">New request</a></div><article class="panel reader"><pre>${escapeHtml(text)}</pre></article>`);
}

function renderError(title, message) {
  return layout(title, `<section class="panel card error"><h1>${escapeHtml(title)}</h1><p class="muted">${escapeHtml(message)}</p><p><a class="button" href="/">Return home</a></p></section>`);
}

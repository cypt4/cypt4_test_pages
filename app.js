'use strict';

const app = document.getElementById('app');

// Cookie path defaults to the site root of the GitHub Pages project
// (e.g. "/repo/"), so cookies are visible on every route of this app.
const DEFAULT_PATH = location.pathname.replace(/[^/]*$/, '') || '/';
const COOKIE_ATTRS = new Set(['samesite', 'secure', 'path', 'domain', 'max-age', 'expires']);
const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// ---------- helpers ----------

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function json(obj) {
  return `<pre>${esc(JSON.stringify(obj, null, 2))}</pre>`;
}

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const qIdx = raw.indexOf('?');
  const path = (qIdx === -1 ? raw : raw.slice(0, qIdx)) || '/';
  const params = new URLSearchParams(qIdx === -1 ? '' : raw.slice(qIdx + 1));
  return { path, params };
}

function paramsToObject(params) {
  const out = {};
  for (const [k, v] of params) {
    if (k in out) {
      out[k] = [].concat(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function allArgs(hashParams) {
  const merged = new URLSearchParams(location.search);
  for (const [k, v] of hashParams) merged.append(k, v);
  return paramsToObject(merged);
}

function pageUrl(hash) {
  return location.origin + location.pathname + hash;
}

function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function b64EncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64DecodeUtf8(b64) {
  const norm = b64.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(norm);
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

// ---------- cookies ----------

function readDocumentCookies() {
  const out = {};
  if (!document.cookie) return out;
  for (const part of document.cookie.split('; ')) {
    const i = part.indexOf('=');
    const name = i === -1 ? '' : part.slice(0, i);
    const value = i === -1 ? part : part.slice(i + 1);
    let decoded = value;
    try { decoded = decodeURIComponent(value); } catch (_) { /* keep raw */ }
    out[name] = decoded;
  }
  return out;
}

// cookieStore (Chromium) exposes SameSite/Secure/Path; other browsers only
// give name=value through document.cookie.
async function readDetailedCookies() {
  if (window.cookieStore && cookieStore.getAll) {
    try {
      const list = await cookieStore.getAll();
      return list.map(c => ({
        name: c.name,
        value: safeDecode(c.value),
        sameSite: c.sameSite ? capitalize(c.sameSite) : null,
        secure: c.secure,
        path: c.path,
        domain: c.domain,
        expires: c.expires ? new Date(c.expires).toISOString() : 'session'
      }));
    } catch (_) { /* fall through */ }
  }
  return Object.entries(readDocumentCookies()).map(([name, value]) => ({
    name, value, sameSite: null, secure: null, path: null, domain: null, expires: null
  }));
}

function safeDecode(v) {
  try { return decodeURIComponent(v); } catch (_) { return v; }
}

function capitalize(s) {
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}

function normalizeSameSite(v) {
  if (!v) return '';
  const s = capitalize(String(v));
  return ['Lax', 'Strict', 'None'].includes(s) ? s : '';
}

function buildCookieString({ name, value, sameSite, secure, path, domain, maxAge }) {
  let s = `${name}=${encodeURIComponent(value)}`;
  s += `; Path=${path || DEFAULT_PATH}`;
  if (domain) s += `; Domain=${domain}`;
  if (maxAge !== '' && maxAge != null) s += `; Max-Age=${maxAge}`;
  if (sameSite) s += `; SameSite=${sameSite}`;
  if (secure) s += '; Secure';
  return s;
}

function setCookie(opts) {
  if (!TOKEN_RE.test(opts.name)) {
    return { ok: false, header: null, error: `Invalid cookie name: "${opts.name}"` };
  }
  const header = buildCookieString(opts);
  const before = readDocumentCookies()[opts.name];
  document.cookie = header;
  const after = readDocumentCookies()[opts.name];
  const expectGone = opts.maxAge !== '' && opts.maxAge != null && Number(opts.maxAge) <= 0;
  const ok = expectGone ? after === undefined || before !== after : after === String(opts.value);
  let error = null;
  if (!ok) {
    error = 'The browser rejected this cookie.';
    if (opts.sameSite === 'None' && !opts.secure) error += ' SameSite=None requires Secure.';
    else if (opts.secure && location.protocol !== 'https:' && location.hostname !== 'localhost') {
      error += ' Secure cookies need HTTPS.';
    }
  }
  return { ok, header, error };
}

async function deleteCookie(name) {
  const detailed = (await readDetailedCookies()).find(c => c.name === name);
  const paths = new Set([detailed?.path, DEFAULT_PATH, '/'].filter(Boolean));
  for (const p of paths) {
    document.cookie = `${name}=; Path=${p}; Max-Age=0`;
    if (detailed?.domain) document.cookie = `${name}=; Path=${p}; Domain=${detailed.domain}; Max-Age=0`;
  }
}

async function deleteAllCookies() {
  for (const c of await readDetailedCookies()) await deleteCookie(c.name);
}

function cookieOptsFromParams(params) {
  return {
    sameSite: normalizeSameSite(params.get('samesite')),
    secure: params.has('secure') ? params.get('secure') !== '0' : params.get('samesite')?.toLowerCase() === 'none',
    path: params.get('path') || '',
    domain: params.get('domain') || '',
    maxAge: params.get('max-age') ?? ''
  };
}

// ---------- views ----------

const routes = [];
function route(pattern, handler) { routes.push({ pattern, handler }); }

route(/^\/$/, () => {
  const items = [
    ['#/get', '/get', 'Query args, URL, origin, referrer, user agent.'],
    ['#/cookies', '/cookies', 'View, add and delete cookies. One-click Lax / Strict / None buttons.'],
    ['#/cookies/set?lax_demo=1&samesite=Lax', '/cookies/set?k=v&samesite=Lax', 'Set cookies from the URL, then redirect to /cookies.'],
    ['#/cookies/delete?lax_demo', '/cookies/delete?k', 'Delete cookies from the URL.'],
    ['#/headers', '/headers', 'Response headers GitHub Pages sends for this site.'],
    ['#/user-agent', '/user-agent', 'Your user agent string.'],
    ['#/uuid', '/uuid', 'A random UUID v4.'],
    ['#/base64/SGVsbG8gcGFnZWJpbg==', '/base64/:value', 'Decode base64 (plus an encoder).'],
    ['#/redirect/3', '/redirect/:n', 'Redirect n times, then land on /get.'],
    ['#/anything?foo=bar', '/anything', 'Echo everything the page can observe.']
  ];
  app.innerHTML = `
    <h1>pagebin</h1>
    <p>A static, browser-only playground inspired by httpbin.org, built to be hosted on GitHub Pages.
       Routes live after <code>#</code>, e.g. <code>${esc(pageUrl('#/cookies'))}</code>.</p>
    <div class="endpoints">
      ${items.map(([href, label, desc]) => `
        <div class="panel"><a href="${esc(href)}"><code>${esc(label)}</code></a><p>${esc(desc)}</p></div>`).join('')}
    </div>`;
});

route(/^\/get$/, ({ params }) => {
  app.innerHTML = `<h1>/get</h1>${json({
    args: allArgs(params),
    url: location.href,
    origin: location.origin,
    referrer: document.referrer || null,
    userAgent: navigator.userAgent,
    language: navigator.language,
    cookies: readDocumentCookies()
  })}`;
});

route(/^\/user-agent$/, () => {
  app.innerHTML = `<h1>/user-agent</h1>${json({ 'user-agent': navigator.userAgent })}`;
});

route(/^\/uuid$/, () => {
  app.innerHTML = `<h1>/uuid</h1>${json({ uuid: uuid() })}<button id="again">Generate another</button>`;
  document.getElementById('again').onclick = () => render();
});

route(/^\/headers$/, async () => {
  app.innerHTML = '<h1>/headers</h1><p>Loading…</p>';
  try {
    const res = await fetch(location.pathname, { method: 'GET', cache: 'no-store' });
    const headers = {};
    res.headers.forEach((v, k) => { headers[k] = v; });
    app.innerHTML = `
      <h1>/headers</h1>
      <p>Static hosting cannot echo request headers back, so this shows the <b>response</b> headers
         returned for <code>${esc(location.pathname)}</code> (only those exposed to JavaScript).</p>
      ${json({ status: res.status, headers })}`;
  } catch (e) {
    app.innerHTML = `<h1>/headers</h1>${json({ error: String(e) })}`;
  }
});

route(/^\/base64\/?(.*)$/, (_, m) => {
  const input = decodeURIComponent(m[1] || '');
  let decoded;
  try { decoded = input ? b64DecodeUtf8(input) : ''; } catch (_) { decoded = 'Incorrect base64 data, try: SGVsbG8gcGFnZWJpbg=='; }
  app.innerHTML = `
    <h1>/base64</h1>
    <pre>${esc(decoded)}</pre>
    <h2>Encode</h2>
    <textarea id="plain" placeholder="Text to encode"></textarea>
    <div class="row"><button id="enc">Encode</button><span id="encOut"></span></div>`;
  document.getElementById('enc').onclick = () => {
    const b = b64EncodeUtf8(document.getElementById('plain').value);
    document.getElementById('encOut').innerHTML = `<a href="#/base64/${encodeURIComponent(b)}"><code>${esc(b)}</code></a>`;
  };
});

route(/^\/redirect\/(\d+)$/, (_, m) => {
  const n = Math.min(parseInt(m[1], 10), 50);
  app.innerHTML = `<h1>/redirect/${n}</h1><p>Redirecting…</p>`;
  setTimeout(() => {
    location.replace(n > 1 ? `#/redirect/${n - 1}` : '#/get');
  }, 400);
});

route(/^\/anything(\/.*)?$/, ({ path, params }) => {
  app.innerHTML = `<h1>/anything</h1>${json({
    path,
    args: allArgs(params),
    url: location.href,
    origin: location.origin,
    referrer: document.referrer || null,
    cookies: readDocumentCookies(),
    userAgent: navigator.userAgent,
    language: navigator.languages,
    screen: { width: screen.width, height: screen.height, dpr: devicePixelRatio },
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    cookieEnabled: navigator.cookieEnabled,
    online: navigator.onLine
  })}`;
});

// httpbin-style: /cookies/set?name=value&other=value[&samesite=Lax&secure&path=/&max-age=60]
route(/^\/cookies\/set$/, ({ params }) => {
  const opts = cookieOptsFromParams(params);
  const results = [];
  for (const [name, value] of params) {
    if (COOKIE_ATTRS.has(name.toLowerCase())) continue;
    results.push({ name, ...setCookie({ ...opts, name, value }) });
  }
  sessionStorage.setItem('pagebin:lastResults', JSON.stringify(results));
  location.replace('#/cookies');
});

// /cookies/delete?name1&name2
route(/^\/cookies\/delete$/, async ({ params }) => {
  for (const name of params.keys()) await deleteCookie(name);
  location.replace('#/cookies');
});

route(/^\/cookies$/, async () => {
  const last = sessionStorage.getItem('pagebin:lastResults');
  sessionStorage.removeItem('pagebin:lastResults');
  const isHttps = location.protocol === 'https:';

  app.innerHTML = `
    <h1>/cookies</h1>

    <h2>Quick add</h2>
    <div class="row">
      <button class="btn-lax" data-quick="Lax">+ Add Lax cookie</button>
      <button class="btn-strict" data-quick="Strict">+ Add Strict cookie</button>
      <button class="btn-none" data-quick="None">+ Add None cookie (Secure)</button>
      <button data-quick="">+ Add cookie without SameSite</button>
      <button class="btn-danger" id="delAll">Delete all</button>
    </div>
    <div id="status" class="status"></div>

    <h2>Custom cookie</h2>
    <form class="grid panel" id="customForm">
      <label>Name<input name="name" required value="my_cookie"></label>
      <label>Value<input name="value" value="hello"></label>
      <label>SameSite
        <select name="sameSite">
          <option value="Lax">Lax</option>
          <option value="Strict">Strict</option>
          <option value="None">None</option>
          <option value="">(not set)</option>
        </select>
      </label>
      <label>Path<input name="path" value="${esc(DEFAULT_PATH)}"></label>
      <label>Domain<input name="domain" placeholder="(host only)"></label>
      <label>Max-Age (seconds)<input name="maxAge" type="number" placeholder="(session)"></label>
      <label class="inline"><input type="checkbox" name="secure" ${isHttps ? 'checked' : ''}> Secure</label>
      <button type="submit">Set cookie</button>
    </form>

    <h2>Current cookies</h2>
    <div id="cookieTable"></div>

    <h2>JSON</h2>
    <div id="cookieJson"></div>

    <h2>Set via URL</h2>
    <p>Open these from another site (or paste them into the address bar) to test cross-site behaviour.
       Any query parameter that isn't an attribute (<code>samesite</code>, <code>secure</code>,
       <code>path</code>, <code>domain</code>, <code>max-age</code>) becomes a cookie.</p>
    <div class="panel">
      ${[
        '#/cookies/set?lax_cookie=1&samesite=Lax',
        '#/cookies/set?strict_cookie=1&samesite=Strict',
        '#/cookies/set?none_cookie=1&samesite=None&secure',
        '#/cookies/set?a=1&b=2&samesite=Lax&max-age=60',
        '#/cookies/delete?lax_cookie&strict_cookie&none_cookie'
      ].map(h => `<div><a href="${esc(h)}"><code>${esc(pageUrl(h))}</code></a></div>`).join('')}
    </div>

    <div class="panel note">
      <b>Limits of a static site:</b> cookies are created with <code>document.cookie</code>, so
      <code>HttpOnly</code> cannot be set, and the page can't see which cookies were actually
      <i>sent</i> with a request. JavaScript can still read Strict/Lax cookies after a cross-site
      navigation, so use DevTools → Network → request → Cookies to check what the browser sent.
      <code>*.github.io</code> is on the Public Suffix List, so each GitHub Pages user/org site is its own "site" for SameSite.
      ${window.cookieStore ? '' : '<br>Your browser has no <code>cookieStore</code> API, so SameSite/Secure/Path columns show "?".'}
    </div>`;

  const statusEl = document.getElementById('status');
  function showStatus(results) {
    statusEl.className = 'status ' + (results.every(r => r.ok) ? 'ok' : 'err');
    statusEl.innerHTML = results.map(r =>
      r.ok ? `✓ Set <code>${esc(r.header)}</code>` : `✗ ${esc(r.error)} ${r.header ? `<code>${esc(r.header)}</code>` : ''}`
    ).join('<br>');
  }

  async function refresh() {
    const cookies = await readDetailedCookies();
    const q = v => v === null || v === undefined ? '?' : esc(v);
    document.getElementById('cookieTable').innerHTML = cookies.length === 0
      ? '<p class="panel">No cookies for this page.</p>'
      : `<table>
          <thead><tr><th>Name</th><th>Value</th><th>SameSite</th><th>Secure</th><th>Path</th><th>Expires</th><th></th></tr></thead>
          <tbody>${cookies.map(c => `
            <tr>
              <td><code>${esc(c.name)}</code></td>
              <td><code>${esc(c.value)}</code></td>
              <td>${c.sameSite ? `<span class="badge ${esc(c.sameSite)}">${esc(c.sameSite)}</span>` : q(c.sameSite)}</td>
              <td>${q(c.secure)}</td>
              <td>${q(c.path)}</td>
              <td>${q(c.expires)}</td>
              <td><button class="btn-danger" data-del="${esc(c.name)}">Delete</button></td>
            </tr>`).join('')}
          </tbody>
        </table>`;
    document.getElementById('cookieJson').innerHTML = json({ cookies: readDocumentCookies() });
  }

  app.querySelectorAll('[data-quick]').forEach(btn => {
    btn.onclick = async () => {
      const sameSite = btn.dataset.quick;
      const name = `${(sameSite || 'nosamesite').toLowerCase()}_cookie`;
      const value = new Date().toISOString();
      const secure = sameSite === 'None' || isHttps;
      showStatus([setCookie({ name, value, sameSite, secure, path: '', domain: '', maxAge: '' })]);
      await refresh();
    };
  });

  document.getElementById('delAll').onclick = async () => {
    await deleteAllCookies();
    statusEl.className = 'status ok';
    statusEl.textContent = 'All cookies deleted.';
    await refresh();
  };

  const form = document.getElementById('customForm');
  const f = form.elements;
  f.sameSite.onchange = () => { if (f.sameSite.value === 'None') f.secure.checked = true; };
  form.onsubmit = async e => {
    e.preventDefault();
    showStatus([setCookie({
      name: f.name.value.trim(),
      value: f.value.value,
      sameSite: f.sameSite.value,
      secure: f.secure.checked,
      path: f.path.value.trim(),
      domain: f.domain.value.trim(),
      maxAge: f.maxAge.value.trim()
    })]);
    await refresh();
  };

  document.getElementById('cookieTable').addEventListener('click', async e => {
    const name = e.target.dataset?.del;
    if (name === undefined) return;
    await deleteCookie(name);
    statusEl.className = 'status ok';
    statusEl.innerHTML = `Deleted <code>${esc(name)}</code>.`;
    await refresh();
  });

  if (last) showStatus(JSON.parse(last));
  await refresh();
});

route(/.*/, ({ path }) => {
  app.innerHTML = `<h1>404</h1>${json({ error: 'Not found', path })}<p><a href="#/">Back to index</a></p>`;
});

// ---------- router ----------

async function render() {
  const ctx = parseHash();
  for (const { pattern, handler } of routes) {
    const m = ctx.path.match(pattern);
    if (m) {
      await handler(ctx, m);
      return;
    }
  }
}

window.addEventListener('hashchange', render);
render();

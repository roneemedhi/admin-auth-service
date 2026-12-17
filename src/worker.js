/**
 * admin-auth-service — shared admin sign-in for *.productbyronee.me
 *
 * One admin account only: roneemedhi@gmail.com (hard-coded on purpose so a
 * mis-set environment variable can never create a different admin).
 * The password is set by Ronee through the /login setup form (Secure Vault);
 * only a salted PBKDF2-SHA256 hash is stored in D1. No password, token or
 * secret is ever logged or returned.
 *
 * Endpoints:
 *   GET  /login                       sign-in / first-time setup page
 *   GET  /admin-check.js              embed snippet for the apps
 *   GET  /api/admin/status            { setupRequired: boolean }
 *   POST /api/admin/setup             create the admin (once, admin email only)
 *   POST /api/admin/login             sign in, sets session cookie
 *   POST /api/admin/logout            sign out, invalidates session
 *   GET  /api/admin/me                { admin: true, email } or 401
 *   POST /api/admin/change-password   authenticated; current + new password
 *
 * Session cookie: ronee_admin_session, Domain=.productbyronee.me so every
 * subdomain app can ask /api/admin/me with credentials:'include'.
 * Only the SHA-256 hash of the session token is stored in D1.
 */

export const ADMIN_EMAIL = 'roneemedhi@gmail.com';
const COOKIE_NAME = 'ronee_admin_session';
const COOKIE_DOMAIN = '.productbyronee.me';
const SESSION_MAX_AGE = 60 * 60 * 24 * 30; // 30 days, seconds
const PBKDF2_ITERATIONS = 100000; // Cloudflare Workers maximum
const MAX_BODY_BYTES = 4096;
const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 256;
const RATE_LIMIT_MAX = 10; // attempts per window, per IP + endpoint
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

const ADMIN_CHECK_JS = String.raw`/* admin-check.js — shared admin detection for *.productbyronee.me apps.
   Include once per app, ideally before the app's own unlock logic runs:
     <script src="https://auth.productbyronee.me/admin-check.js"></script>
   Then in app code, treat admin as fully unlocked, e.g.:
     window.__adminReady.then(function (isAdmin) { if (isAdmin) unlockEverything(); });
     window.addEventListener('admin-unlocked', unlockEverything);
   This is a UX bypass for content already shipped to the browser (soft gates).
   Anything truly server-gated must still be authorised server-side. */
(function () {
  'use strict';
  var AUTH_ORIGIN = 'https://auth.productbyronee.me';
  window.__ADMIN__ = false;

  function badge(text, href, title) {
    function add() {
      if (document.getElementById('ronee-admin-badge')) return;
      var el = document.createElement(href ? 'a' : 'span');
      el.id = 'ronee-admin-badge';
      el.textContent = text;
      if (href) el.href = href;
      if (title) el.title = title;
      el.setAttribute('style',
        'position:fixed;right:10px;bottom:10px;z-index:2147483000;' +
        'font:12px/1.4 system-ui,sans-serif;padding:4px 10px;border-radius:999px;' +
        'background:rgba(20,20,30,.82);color:#f5d67b;text-decoration:none;' +
        'border:1px solid rgba(245,214,123,.5);opacity:.85');
      document.body.appendChild(el);
    }
    if (document.body) add();
    else document.addEventListener('DOMContentLoaded', add);
  }

  window.__adminReady = fetch(AUTH_ORIGIN + '/api/admin/me', {
    credentials: 'include',
    headers: { 'Accept': 'application/json' }
  }).then(function (res) {
    return res.ok ? res.json() : { admin: false };
  }).then(function (data) {
    if (data && data.admin) {
      window.__ADMIN__ = true;
      document.documentElement.classList.add('admin-unlocked');
      window.dispatchEvent(new CustomEvent('admin-unlocked', { detail: { email: data.email } }));
      badge('Admin ✓', null, 'Signed in as admin — full access');
      return true;
    }
    badge('Admin', AUTH_ORIGIN + '/login?next=' + encodeURIComponent(location.href),
      'Admin sign-in');
    return false;
  }).catch(function () {
    /* Auth service unreachable: app keeps working as a normal visitor app. */
    return false;
  });
})();`;

/* ------------------------------------------------------------------ utils */

const encoder = new TextEncoder();

function bytesToBase64(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function pbkdf2(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations }, key, 256);
  return new Uint8Array(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return { salt: bytesToBase64(salt), hash: bytesToBase64(hash), iterations: PBKDF2_ITERATIONS };
}
async function verifyPassword(password, record) {
  const candidate = await pbkdf2(password, base64ToBytes(record.salt), record.iterations);
  return timingSafeEqual(candidate, base64ToBytes(record.password_hash));
}

/* ------------------------------------------------------------- CORS / CSRF */

/** Only https://productbyronee.me and https://<one-label>.productbyronee.me */
export function isAllowedOrigin(origin) {
  if (!origin || typeof origin !== 'string') return false;
  let url;
  try { url = new URL(origin); } catch { return false; }
  if (url.protocol !== 'https:') return false;
  if (url.hostname === 'productbyronee.me') return true;
  return /^[a-z0-9-]+\.productbyronee\.me$/.test(url.hostname);
}

function corsHeaders(request) {
  const origin = request.headers.get('Origin');
  if (!isAllowedOrigin(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Vary': 'Origin',
  };
}

function json(request, status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

/**
 * CSRF guard for state-changing requests. Browsers always send Origin on
 * POST fetches/forms, so: a present-but-disallowed Origin is rejected, and
 * cookie-authenticated POSTs additionally require an allowed Origin.
 * SameSite=Lax on the cookie is the second layer.
 */
function originOk(request, { requireOrigin = false } = {}) {
  const origin = request.headers.get('Origin');
  if (!origin) return !requireOrigin;
  return isAllowedOrigin(origin);
}

/* ------------------------------------------------------------------- body */

async function readJsonBody(request) {
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > MAX_BODY_BYTES) return null;
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return null;
  try {
    const parsed = JSON.parse(text || '{}');
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function validPassword(pw) {
  return typeof pw === 'string' && pw.length >= MIN_PASSWORD_LENGTH && pw.length <= MAX_PASSWORD_LENGTH;
}
function normaliseEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

/* --------------------------------------------------------------------- D1 */

async function ensureSchema(db) {
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS admin_users (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       email TEXT NOT NULL UNIQUE,
       password_hash TEXT NOT NULL,
       salt TEXT NOT NULL,
       iterations INTEGER NOT NULL,
       created_at INTEGER NOT NULL
     )`).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS admin_sessions (
       token_hash TEXT PRIMARY KEY,
       email TEXT NOT NULL,
       created_at INTEGER NOT NULL,
       expires_at INTEGER NOT NULL
     )`).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS rate_limits (
       key TEXT PRIMARY KEY,
       count INTEGER NOT NULL,
       window_start INTEGER NOT NULL
     )`).run();
}

async function getAdmin(db) {
  return db.prepare('SELECT * FROM admin_users WHERE email = ?').bind(ADMIN_EMAIL).first();
}
async function adminCount(db) {
  const row = await db.prepare('SELECT COUNT(*) AS c FROM admin_users').first();
  return row ? Number(row.c) : 0;
}

/** Returns true when the caller is over the limit (and records the attempt). */
async function rateLimited(db, request, bucket) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = `${bucket}:${ip}`;
  const now = Date.now();
  const row = await db.prepare('SELECT * FROM rate_limits WHERE key = ?').bind(key).first();
  if (!row || now - row.window_start >= RATE_LIMIT_WINDOW_MS) {
    await db.prepare('INSERT OR REPLACE INTO rate_limits (key, count, window_start) VALUES (?, ?, ?)')
      .bind(key, 1, now).run();
    return false;
  }
  if (row.count >= RATE_LIMIT_MAX) return true;
  await db.prepare('INSERT OR REPLACE INTO rate_limits (key, count, window_start) VALUES (?, ?, ?)')
    .bind(key, row.count + 1, row.window_start).run();
  return false;
}

/* ---------------------------------------------------------------- sessions */

function sessionCookie(token) {
  return `${COOKIE_NAME}=${token}; Path=/; Domain=${COOKIE_DOMAIN}; Max-Age=${SESSION_MAX_AGE}; HttpOnly; Secure; SameSite=Lax`;
}
function clearCookie() {
  return `${COOKIE_NAME}=; Path=/; Domain=${COOKIE_DOMAIN}; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}
function readSessionToken(request) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === COOKIE_NAME) return rest.join('=');
  }
  return null;
}
async function createSession(db) {
  const token = bytesToBase64Url(randomBytes(32));
  const now = Date.now();
  await db.prepare('INSERT INTO admin_sessions (token_hash, email, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256Hex(token), ADMIN_EMAIL, now, now + SESSION_MAX_AGE * 1000).run();
  return token;
}
async function sessionEmail(db, request) {
  const token = readSessionToken(request);
  if (!token) return null;
  const row = await db.prepare('SELECT * FROM admin_sessions WHERE token_hash = ?')
    .bind(await sha256Hex(token)).first();
  if (!row || row.email !== ADMIN_EMAIL || row.expires_at <= Date.now()) return null;
  return row.email;
}

/* ---------------------------------------------------------------- handlers */

async function handleSetup(request, db) {
  if (!originOk(request)) return json(request, 403, { error: 'Forbidden.' });
  if (await rateLimited(db, request, 'setup')) {
    return json(request, 429, { error: 'Too many attempts. Try again later.' });
  }
  const body = await readJsonBody(request);
  if (!body) return json(request, 400, { error: 'Invalid request.' });
  // Generic rejection: never reveal whether setup is open or which email is valid.
  if (normaliseEmail(body.email) !== ADMIN_EMAIL || !validPassword(body.password)) {
    return json(request, 403, { error: 'Setup is not available.' });
  }
  if ((await adminCount(db)) > 0) {
    return json(request, 403, { error: 'Setup is not available.' });
  }
  const { salt, hash, iterations } = await hashPassword(body.password);
  try {
    await db.prepare(
      'INSERT INTO admin_users (email, password_hash, salt, iterations, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(ADMIN_EMAIL, hash, salt, iterations, Date.now()).run();
  } catch {
    // UNIQUE(email) race: another setup won. Same generic answer.
    return json(request, 403, { error: 'Setup is not available.' });
  }
  const token = await createSession(db);
  return json(request, 201, { admin: true, email: ADMIN_EMAIL }, { 'Set-Cookie': sessionCookie(token) });
}

async function handleLogin(request, db) {
  if (!originOk(request)) return json(request, 403, { error: 'Forbidden.' });
  if (await rateLimited(db, request, 'login')) {
    return json(request, 429, { error: 'Too many attempts. Try again later.' });
  }
  const body = await readJsonBody(request);
  if (!body || typeof body.password !== 'string' || body.password.length > MAX_PASSWORD_LENGTH) {
    return json(request, 400, { error: 'Invalid request.' });
  }
  const admin = await getAdmin(db);
  const emailOk = normaliseEmail(body.email) === ADMIN_EMAIL;
  let passwordOk = false;
  if (admin && emailOk) {
    passwordOk = await verifyPassword(body.password, admin);
  } else {
    // Burn equivalent PBKDF2 time so timing does not reveal account state.
    await pbkdf2(body.password, randomBytes(16), PBKDF2_ITERATIONS);
  }
  if (!passwordOk) return json(request, 401, { error: 'Invalid email or password.' });
  const token = await createSession(db);
  return json(request, 200, { admin: true, email: ADMIN_EMAIL }, { 'Set-Cookie': sessionCookie(token) });
}

async function handleLogout(request, db) {
  if (!originOk(request, { requireOrigin: true })) return json(request, 403, { error: 'Forbidden.' });
  const token = readSessionToken(request);
  if (token) {
    await db.prepare('DELETE FROM admin_sessions WHERE token_hash = ?')
      .bind(await sha256Hex(token)).run();
  }
  return json(request, 200, { admin: false }, { 'Set-Cookie': clearCookie() });
}

async function handleMe(request, db) {
  const email = await sessionEmail(db, request);
  if (!email) return json(request, 401, { admin: false });
  return json(request, 200, { admin: true, email });
}

async function handleChangePassword(request, db) {
  if (!originOk(request, { requireOrigin: true })) return json(request, 403, { error: 'Forbidden.' });
  const email = await sessionEmail(db, request);
  if (!email) return json(request, 401, { error: 'Not signed in.' });
  if (await rateLimited(db, request, 'change-password')) {
    return json(request, 429, { error: 'Too many attempts. Try again later.' });
  }
  const body = await readJsonBody(request);
  if (!body || typeof body.currentPassword !== 'string' || !validPassword(body.newPassword)) {
    return json(request, 400, { error: 'Invalid request.' });
  }
  const admin = await getAdmin(db);
  if (!admin || !(await verifyPassword(body.currentPassword, admin))) {
    return json(request, 401, { error: 'Invalid email or password.' });
  }
  const { salt, hash, iterations } = await hashPassword(body.newPassword);
  await db.prepare('UPDATE admin_users SET password_hash = ?, salt = ?, iterations = ? WHERE email = ?')
    .bind(hash, salt, iterations, ADMIN_EMAIL).run();
  // Invalidate every existing session, then issue a fresh one for this browser.
  await db.prepare('DELETE FROM admin_sessions WHERE email = ?').bind(ADMIN_EMAIL).run();
  const token = await createSession(db);
  return json(request, 200, { admin: true, email: ADMIN_EMAIL }, { 'Set-Cookie': sessionCookie(token) });
}

/* -------------------------------------------------------------------- page */

const LOGIN_PAGE = `<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Admin sign-in</title>
<style>
  body{font-family:system-ui,sans-serif;background:#10101a;color:#f2ead8;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;box-sizing:border-box}
  main{background:#1a1a2a;border:1px solid #3a3450;border-radius:16px;padding:28px;max-width:380px;width:100%;box-sizing:border-box}
  html,body{overflow-x:clip} img{max-width:100%;height:auto} .rm-footer{max-width:100%;box-sizing:border-box;overflow-wrap:anywhere}
  h1{font-size:20px;margin:0 0 6px} p{color:#b9b2a0;font-size:14px;margin:0 0 18px}
  label{display:block;font-size:13px;margin:14px 0 6px}
  input{width:100%;box-sizing:border-box;padding:11px;border-radius:10px;border:1px solid #3a3450;background:#10101a;color:#fff;font-size:15px}
  button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:#f5d67b;color:#191408;font-weight:700;font-size:15px;cursor:pointer;min-height:44px}
  #msg{min-height:20px;font-size:14px;margin-top:14px} .err{color:#ff9c9c} .ok{color:#9fe8b1}
</style>
</head>
<body>
<main>
  <h1 id="title">Admin sign-in</h1>
  <p id="sub">Full access to every productbyronee.me app, no payments.</p>
  <form id="form" autocomplete="on">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="username" required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <div id="newpw-wrap" hidden>
      <label for="newpassword">New password</label>
      <input id="newpassword" type="password" autocomplete="new-password">
    </div>
    <button id="submit" type="submit">Sign in</button>
  </form>
  <p id="msg" role="status"></p>
  <p><a href="#" id="toggle-change" style="color:#f5d67b;font-size:13px">Change password instead</a></p>
</main>
<footer class="rm-footer" style="padding:28px 16px 34px;text-align:center;font-size:.88rem;line-height:1.6;opacity:.85;border-top:1px solid rgba(127,127,127,.25);margin-top:48px">© Ronee Medhi · <a href="https://productbyronee.me/" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;text-underline-offset:3px">productbyronee.me</a> · <a href="https://www.linkedin.com/in/roneemedhi/" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;text-underline-offset:3px">LinkedIn</a></footer>
<script>
(function () {
  var mode = 'login'; // 'login' | 'setup' | 'change'
  var msg = document.getElementById('msg');
  var title = document.getElementById('title');
  var sub = document.getElementById('sub');
  var submit = document.getElementById('submit');
  function safeNext() {
    var next = new URLSearchParams(location.search).get('next');
    try {
      var u = new URL(next);
      if (u.protocol === 'https:' && (u.hostname === 'productbyronee.me' || /^[a-z0-9-]+\\.productbyronee\\.me$/.test(u.hostname))) return u.href;
    } catch (e) {}
    return 'https://productbyronee.me';
  }
  function setMode(m) {
    mode = m;
    document.getElementById('newpw-wrap').hidden = m !== 'change';
    document.getElementById('password').autocomplete = m === 'login' ? 'current-password' : 'new-password';
    title.textContent = m === 'setup' ? 'Set up admin account' : m === 'change' ? 'Change admin password' : 'Admin sign-in';
    sub.textContent = m === 'setup'
      ? 'First-time setup. Use the admin email and the password from your Secure Vault.'
      : m === 'change' ? 'Sign-in required. All other sessions will be signed out.'
      : 'Full access to every productbyronee.me app, no payments.';
    submit.textContent = m === 'setup' ? 'Create admin account' : m === 'change' ? 'Change password' : 'Sign in';
  }
  fetch('/api/admin/status').then(function (r) { return r.json(); }).then(function (d) {
    if (d.setupRequired) setMode('setup');
  }).catch(function () {});
  document.getElementById('toggle-change').addEventListener('click', function (e) {
    e.preventDefault();
    setMode(mode === 'change' ? 'login' : 'change');
  });
  document.getElementById('form').addEventListener('submit', function (e) {
    e.preventDefault();
    msg.textContent = ''; msg.className = '';
    var email = document.getElementById('email').value;
    var password = document.getElementById('password').value;
    var path, payload;
    if (mode === 'setup') { path = '/api/admin/setup'; payload = { email: email, password: password }; }
    else if (mode === 'change') {
      path = '/api/admin/change-password';
      payload = { currentPassword: password, newPassword: document.getElementById('newpassword').value };
    } else { path = '/api/admin/login'; payload = { email: email, password: password }; }
    submit.disabled = true;
    fetch(path, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (r) {
      return r.json().then(function (d) { return { ok: r.ok, data: d }; });
    }).then(function (res) {
      submit.disabled = false;
      if (res.ok) {
        msg.className = 'ok';
        msg.textContent = mode === 'change' ? 'Password changed.' : 'Signed in as admin. Redirecting…';
        if (mode !== 'change') setTimeout(function () { location.href = safeNext(); }, 600);
      } else {
        msg.className = 'err';
        msg.textContent = (res.data && res.data.error) || 'Something went wrong.';
      }
    }).catch(function () {
      submit.disabled = false;
      msg.className = 'err'; msg.textContent = 'Network error. Try again.';
    });
  });
})();
</script>
</body>
</html>`;

/* ------------------------------------------------------------------ router */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') {
      if (!isAllowedOrigin(request.headers.get('Origin'))) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders(request),
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
        },
      });
    }

    if (pathname === '/' || pathname === '/login') {
      if (request.method !== 'GET') return json(request, 405, { error: 'Method not allowed.' });
      return new Response(LOGIN_PAGE, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
        },
      });
    }

    if (pathname === '/admin-check.js') {
      if (request.method !== 'GET') return json(request, 405, { error: 'Method not allowed.' });
      return new Response(ADMIN_CHECK_JS, {
        headers: {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'public, max-age=3600',
          'X-Content-Type-Options': 'nosniff',
          'Access-Control-Allow-Origin': '*', // public snippet; contains no secrets
        },
      });
    }

    if (!pathname.startsWith('/api/admin/')) {
      return json(request, 404, { error: 'Not found.' });
    }
    if (!env || !env.DB) return json(request, 503, { error: 'Auth service not configured.' });

    try {
      await ensureSchema(env.DB);
      switch (`${request.method} ${pathname}`) {
        case 'GET /api/admin/status':
          return json(request, 200, { setupRequired: (await adminCount(env.DB)) === 0 });
        case 'POST /api/admin/setup': return handleSetup(request, env.DB);
        case 'POST /api/admin/login': return handleLogin(request, env.DB);
        case 'POST /api/admin/logout': return handleLogout(request, env.DB);
        case 'GET /api/admin/me': return handleMe(request, env.DB);
        case 'POST /api/admin/change-password': return handleChangePassword(request, env.DB);
        default: return json(request, 404, { error: 'Not found.' });
      }
    } catch {
      // Never leak internals (or anything credential-adjacent) in errors.
      return json(request, 500, { error: 'Something went wrong.' });
    }
  },
};

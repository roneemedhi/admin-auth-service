/**
 * Local tests for admin-auth-service. Mock D1 (in-memory) + real worker code.
 * Run: npm test   (or: node tests/run.mjs)
 * Test passwords below are throwaway fixtures, not real credentials.
 */
import worker, { isAllowedOrigin, ADMIN_EMAIL } from '../src/worker.js';
import { readFileSync } from 'node:fs';

let passed = 0, failed = 0;
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failed++; console.log(`  ✗ ${name} ${extra}`); }
}

/* ------------------------------------------------------------ mock D1 */
function mockDb() {
  const users = new Map();      // email -> row
  const sessions = new Map();   // token_hash -> row
  const limits = new Map();     // key -> row
  return {
    _users: users, _sessions: sessions,
    prepare(sql) {
      const s = sql.replace(/\s+/g, ' ').trim();
      let args = [];
      const stmt = {
        bind(...a) { args = a; return stmt; },
        async first() {
          if (s.startsWith('SELECT * FROM admin_users WHERE email')) return users.get(args[0]) || null;
          if (s.startsWith('SELECT COUNT(*) AS c FROM admin_users')) return { c: users.size };
          if (s.startsWith('SELECT * FROM admin_sessions WHERE token_hash')) return sessions.get(args[0]) || null;
          if (s.startsWith('SELECT * FROM rate_limits WHERE key')) return limits.get(args[0]) || null;
          throw new Error('mock first(): unhandled SQL: ' + s);
        },
        async run() {
          if (s.startsWith('CREATE TABLE')) return { success: true };
          if (s.startsWith('INSERT INTO admin_users')) {
            const [email, password_hash, salt, iterations, created_at] = args;
            if (users.has(email)) throw new Error('UNIQUE constraint failed');
            users.set(email, { email, password_hash, salt, iterations, created_at });
            return { success: true };
          }
          if (s.startsWith('UPDATE admin_users')) {
            const [password_hash, salt, iterations, email] = args;
            Object.assign(users.get(email), { password_hash, salt, iterations });
            return { success: true };
          }
          if (s.startsWith('INSERT INTO admin_sessions')) {
            const [token_hash, email, created_at, expires_at] = args;
            sessions.set(token_hash, { token_hash, email, created_at, expires_at });
            return { success: true };
          }
          if (s.startsWith('DELETE FROM admin_sessions WHERE token_hash')) { sessions.delete(args[0]); return { success: true }; }
          if (s.startsWith('DELETE FROM admin_sessions WHERE email')) {
            for (const [k, v] of sessions) if (v.email === args[0]) sessions.delete(k);
            return { success: true };
          }
          if (s.startsWith('INSERT OR REPLACE INTO rate_limits')) {
            const [key, count, window_start] = args;
            limits.set(key, { key, count, window_start });
            return { success: true };
          }
          throw new Error('mock run(): unhandled SQL: ' + s);
        },
      };
      return stmt;
    },
  };
}

/* ------------------------------------------------------------ helpers */
const ORIGIN = 'https://property.productbyronee.me';
function req(path, { method = 'GET', body, origin = ORIGIN, cookie, ip = '203.0.113.7' } = {}) {
  const headers = { 'CF-Connecting-IP': ip };
  if (origin) headers.Origin = origin;
  if (cookie) headers.Cookie = cookie;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  return new Request('https://auth.productbyronee.me' + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
}
const cookieOf = (res) => (res.headers.get('Set-Cookie') || '').split(';')[0];
const TEST_PW = 'throwaway-test-password-1';
const TEST_PW2 = 'throwaway-test-password-2';

async function main() {
  console.log('CORS origin rules');
  check('apex allowed', isAllowedOrigin('https://productbyronee.me'));
  check('subdomain allowed', isAllowedOrigin('https://ats.productbyronee.me'));
  check('http denied', !isAllowedOrigin('http://ats.productbyronee.me'));
  check('other domain denied', !isAllowedOrigin('https://evil.example.com'));
  check('lookalike denied', !isAllowedOrigin('https://productbyronee.me.evil.com'));
  check('nested subdomain denied', !isAllowedOrigin('https://a.b.productbyronee.me'));
  check('null denied', !isAllowedOrigin(null));

  const db = mockDb();
  const env = { DB: db };

  console.log('setup');
  let res = await worker.fetch(req('/api/admin/status'), env);
  check('status: setupRequired true initially', res.status === 200 && (await res.json()).setupRequired === true);

  res = await worker.fetch(req('/api/admin/setup', { method: 'POST', body: { email: 'someone@example.com', password: TEST_PW } }), env);
  check('setup with wrong email rejected (403 generic)', res.status === 403);
  check('no admin created by wrong-email setup', db._users.size === 0);

  res = await worker.fetch(req('/api/admin/setup', { method: 'POST', body: { email: ADMIN_EMAIL, password: 'short' } }), env);
  check('setup with short password rejected', res.status === 403 && db._users.size === 0);

  res = await worker.fetch(req('/api/admin/setup', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW } }), env);
  const setupCookie = cookieOf(res);
  check('setup with admin email succeeds (201)', res.status === 201);
  check('setup sets session cookie', setupCookie.startsWith('ronee_admin_session='));
  const setCookie = res.headers.get('Set-Cookie') || '';
  check('cookie HttpOnly+Secure+SameSite=Lax+Domain', /HttpOnly/.test(setCookie) && /Secure/.test(setCookie)
    && /SameSite=Lax/.test(setCookie) && /Domain=\.productbyronee\.me/.test(setCookie));
  const stored = db._users.get(ADMIN_EMAIL);
  check('password stored only as salted hash', stored && stored.password_hash !== TEST_PW
    && !JSON.stringify(stored).includes(TEST_PW) && stored.salt.length > 10 && stored.iterations === 100000);
  check('session stored only as hash', ![...db._sessions.keys()].join().includes(setupCookie.split('=')[1]));

  res = await worker.fetch(req('/api/admin/setup', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW2 } }), env);
  check('second setup rejected (once only)', res.status === 403);
  res = await worker.fetch(req('/api/admin/status'), env);
  check('status: setupRequired false after setup', (await res.json()).setupRequired === false);

  console.log('me / login / logout');
  res = await worker.fetch(req('/api/admin/me', { cookie: setupCookie }), env);
  const meBody = await res.json();
  check('me with session: admin true', res.status === 200 && meBody.admin === true && meBody.email === ADMIN_EMAIL);
  check('me CORS reflects allowed origin + credentials',
    res.headers.get('Access-Control-Allow-Origin') === ORIGIN
    && res.headers.get('Access-Control-Allow-Credentials') === 'true');

  res = await worker.fetch(req('/api/admin/me'), env);
  check('me without session: 401 admin false', res.status === 401 && (await res.json()).admin === false);

  res = await worker.fetch(req('/api/admin/me', { cookie: 'ronee_admin_session=forged-token-value' }), env);
  check('me with forged token: 401', res.status === 401);

  res = await worker.fetch(req('/api/admin/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: 'wrong-password' } }), env);
  const wrongBody = await res.json();
  check('login wrong password: 401 generic', res.status === 401 && wrongBody.error === 'Invalid email or password.');

  res = await worker.fetch(req('/api/admin/login', { method: 'POST', body: { email: 'someone@example.com', password: TEST_PW } }), env);
  check('login wrong email: same 401 generic', res.status === 401 && (await res.json()).error === wrongBody.error);

  res = await worker.fetch(req('/api/admin/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW } }), env);
  const loginCookie = cookieOf(res);
  check('login correct: 200 + cookie', res.status === 200 && loginCookie.startsWith('ronee_admin_session='));

  res = await worker.fetch(req('/api/admin/logout', { method: 'POST', cookie: loginCookie, body: {} }), env);
  check('logout: 200 + cookie cleared', res.status === 200 && /Max-Age=0/.test(res.headers.get('Set-Cookie') || ''));
  res = await worker.fetch(req('/api/admin/me', { cookie: loginCookie }), env);
  check('me after logout: session invalidated (401)', res.status === 401);

  console.log('change-password');
  res = await worker.fetch(req('/api/admin/change-password', { method: 'POST', body: { currentPassword: TEST_PW, newPassword: TEST_PW2 } }), env);
  check('change-password unauthenticated: 401', res.status === 401);

  res = await worker.fetch(req('/api/admin/change-password', {
    method: 'POST', cookie: setupCookie, body: { currentPassword: 'not-the-password', newPassword: TEST_PW2 },
  }), env);
  check('change-password wrong current: 401 generic', res.status === 401);

  res = await worker.fetch(req('/api/admin/change-password', {
    method: 'POST', cookie: setupCookie, body: { currentPassword: TEST_PW, newPassword: TEST_PW2 },
  }), env);
  const changedCookie = cookieOf(res);
  check('change-password correct: 200 + fresh cookie', res.status === 200 && changedCookie.startsWith('ronee_admin_session='));
  res = await worker.fetch(req('/api/admin/me', { cookie: setupCookie }), env);
  check('old session invalidated after change', res.status === 401);
  res = await worker.fetch(req('/api/admin/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW } }), env);
  check('old password no longer works', res.status === 401);
  res = await worker.fetch(req('/api/admin/login', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW2 } }), env);
  check('new password works', res.status === 200);

  console.log('CORS / CSRF / misc');
  res = await worker.fetch(req('/api/admin/me', { method: 'OPTIONS', origin: 'https://ats.productbyronee.me' }), env);
  check('preflight allowed origin: 204 + credentials', res.status === 204
    && res.headers.get('Access-Control-Allow-Origin') === 'https://ats.productbyronee.me'
    && res.headers.get('Access-Control-Allow-Credentials') === 'true');
  res = await worker.fetch(req('/api/admin/me', { method: 'OPTIONS', origin: 'https://evil.example.com' }), env);
  check('preflight disallowed origin: 403, no CORS grant', res.status === 403
    && !res.headers.get('Access-Control-Allow-Origin'));
  res = await worker.fetch(req('/api/admin/login', {
    method: 'POST', origin: 'https://evil.example.com', body: { email: ADMIN_EMAIL, password: TEST_PW2 },
  }), env);
  check('POST from disallowed origin: 403', res.status === 403);
  res = await worker.fetch(req('/api/admin/logout', { method: 'POST', origin: null, cookie: changedCookie, body: {} }), env);
  check('cookie POST without Origin: 403 (CSRF guard)', res.status === 403);
  res = await worker.fetch(req('/api/admin/me', { origin: 'https://evil.example.com', cookie: changedCookie }), env);
  check('me from disallowed origin gets no CORS grant', !res.headers.get('Access-Control-Allow-Origin'));
  res = await worker.fetch(req('/api/admin/login', {
    method: 'POST', body: { email: ADMIN_EMAIL, password: 'x'.repeat(5000) },
  }), env);
  check('oversized body rejected', res.status === 400);
  res = await worker.fetch(req('/nope'), env);
  check('unknown route: 404', res.status === 404);
  res = await worker.fetch(req('/api/admin/me'), {});
  check('missing D1 binding: 503', res.status === 503);

  console.log('pages / snippet');
  res = await worker.fetch(req('/login', { origin: null }), env);
  const page = await res.text();
  check('login page served with form + CSP', res.status === 200 && page.includes('Admin sign-in')
    && (res.headers.get('Content-Security-Policy') || '').includes("default-src 'none'"));
  res = await worker.fetch(req('/admin-check.js', { origin: null }), env);
  const served = await res.text();
  const file = readFileSync(new URL('../public/admin-check.js', import.meta.url), 'utf8');
  check('served admin-check.js matches public/admin-check.js', served.trim() === file.trim());
  check('snippet sets __ADMIN__ + event + badge', served.includes('__ADMIN__')
    && served.includes('admin-unlocked') && served.includes('ronee-admin-badge'));

  console.log('rate limiting');
  const db2 = mockDb();
  const env2 = { DB: db2 };
  await worker.fetch(req('/api/admin/setup', { method: 'POST', body: { email: ADMIN_EMAIL, password: TEST_PW } }), env2);
  let lastStatus = 0;
  for (let i = 0; i < 12; i++) {
    const r = await worker.fetch(req('/api/admin/login', {
      method: 'POST', ip: '198.51.100.9', body: { email: ADMIN_EMAIL, password: 'wrong-password' },
    }), env2);
    lastStatus = r.status;
  }
  check('login rate-limited after 10 attempts (429)', lastStatus === 429);
  const otherIp = await worker.fetch(req('/api/admin/login', {
    method: 'POST', ip: '198.51.100.10', body: { email: ADMIN_EMAIL, password: TEST_PW },
  }), env2);
  check('different IP not rate-limited', otherIp.status === 200);

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });

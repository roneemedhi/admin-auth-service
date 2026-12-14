# Admin Auth Service — shared admin sign-in for *.productbyronee.me

🚀 **Live Production App:** [https://auth.productbyronee.me](https://auth.productbyronee.me)
🌐 **Full Executive Portfolio:** [productbyronee.me](https://productbyronee.me)

> One admin account (`the admin account`) with full access and no payments
> across every app Ronee has built and will build (rule set 14 Dec 2026).

**Status: built and tested locally only. Not deployed.** Deploy needs Ronee's
approval (steps below). No password or secret exists in this repo: the admin
password lives in Ronee's Secure Vault and is typed by her into the setup form;
only a salted PBKDF2-SHA256 hash is stored in D1.

## How it works

- Cloudflare Worker at `https://auth.productbyronee.me` + D1 database `admin-auth` (binding `DB`).
- Ronee signs in once at `https://auth.productbyronee.me/login`. The worker sets
  an `HttpOnly; Secure; SameSite=Lax` cookie with `Domain=.productbyronee.me`,
  so every subdomain app can detect her.
- Each app includes one script tag:
  ```html
  <script src="https://auth.productbyronee.me/admin-check.js"></script>
  ```
  The snippet calls `GET /api/admin/me` with credentials. If admin, it sets
  `window.__ADMIN__ = true`, adds the `admin-unlocked` class to `<html>`,
  dispatches `CustomEvent('admin-unlocked')`, resolves `window.__adminReady`
  with `true`, and shows a small "Admin ✓" badge. If not admin, it shows a
  small unobtrusive "Admin" link to the login page (with `?next=` back to the
  app). If the auth service is unreachable, the app behaves as a normal
  visitor app — nothing breaks.
- App code then treats admin as fully unlocked, e.g.:
  ```js
  window.__adminReady.then(isAdmin => { if (isAdmin) unlockEverything(); });
  window.addEventListener('admin-unlocked', unlockEverything);
  ```

## Endpoints

| Route | Purpose |
|---|---|
| `GET /login` | Sign-in page; switches to first-time setup / change-password modes |
| `GET /admin-check.js` | Embed snippet (public, no secrets) |
| `GET /api/admin/status` | `{ setupRequired }` — drives the setup form |
| `POST /api/admin/setup` | Creates the admin **once**, only for `the admin account`, password supplied in the request |
| `POST /api/admin/login` | Sign in; generic `401 Invalid email or password.` on any failure |
| `POST /api/admin/logout` | Invalidates the session, clears the cookie |
| `GET /api/admin/me` | `{ admin: true, email }` or `401 { admin: false }` |
| `POST /api/admin/change-password` | Authenticated; current + new password; invalidates all other sessions |

There is **no public signup** — the admin email is hard-coded in
`src/worker.js` so a mis-set environment variable can never create a
different admin.

## Security

- PBKDF2-SHA256, 100,000 iterations (Workers maximum), per-password 16-byte salt,
  constant-time comparison. Dummy PBKDF2 run on unknown-email logins so timing
  does not reveal account state; all auth failures return identical generic errors.
- Session tokens: 32 random bytes; only their SHA-256 hash is stored in D1.
  30-day expiry. Logout and password change invalidate server-side.
- Rate limiting: 10 attempts / 15 minutes / IP on setup, login, change-password
  (D1-backed, so it holds across worker isolates).
- CORS: reflects only `https://productbyronee.me` and
  `https://<one-label>.productbyronee.me`, with credentials; preflight handled.
- CSRF: disallowed `Origin` on any POST is rejected; cookie-authenticated POSTs
  (logout, change-password) require an allowed `Origin`; cookie is `SameSite=Lax`.
- Request bodies capped at 4 KB; login page served with a strict CSP, `noindex`.
- Nothing credential-shaped is logged or returned. Errors never leak internals.

### Residuals / honest limits

- **Client-side admin bypass is a UX unlock, not content protection.** Most apps
  are static with soft client-side gates, so their "paid" content already ships
  to every browser. Admin detection just flips the same switch a payment code
  flips. Anything that must truly stay server-gated (e.g. property's paid 3D
  scenes) must keep server-side authorisation — property already has its own
  D1 auth/admin and is not weakened by this service.
- PBKDF2 at 100k iterations is below OWASP's 600k recommendation because that
  is the Cloudflare Workers cap; a strong vault-generated password matters.
- No MFA, no email verification/reset (single known admin; recovery = delete the
  `admin_users` row in D1 and re-run setup, or change password while signed in).
- `GET /api/admin/status` reveals only whether setup has happened.
- Cookie is not `__Host-` prefixed because it must span subdomains
  (`Domain=.productbyronee.me`); `HttpOnly` + `Secure` + `SameSite=Lax` still apply.
  Any compromised subdomain could set cookies for the parent domain — keep
  subdomain apps free of XSS (they already escape user input).

## Tests

```bash
npm run check   # syntax: worker, snippet, tests
npm test        # 46 assertions, mock D1, real worker code
```

Covered: setup once only, wrong email rejected, short password rejected,
hash-only storage, login ok/wrong generic, `me` with/without/forged session,
logout invalidation, change-password (incl. old session/password death),
CORS allow/deny + preflight, CSRF origin guard, oversized body, rate limit,
login page + snippet served identically to `public/admin-check.js`.

## Deploy steps (need Ronee's approval first — nothing here is done yet)

1. **Create D1 database** `admin-auth` in the Cloudflare dashboard
   (Workers & Pages → D1 → Create), or `npx wrangler d1 create admin-auth`.
2. Put its `database_id` into `wrangler.toml` (replacing the placeholder).
3. **Apply schema** (optional — the worker also creates tables if missing):
   `npx wrangler d1 execute admin-auth --remote --file=schema.sql`
4. **Deploy the worker** with the custom domain `auth.productbyronee.me`:
   `npx wrangler deploy` (route is declared in `wrangler.toml`), or create the
   Worker in the dashboard, paste `src/worker.js`, bind D1 as `DB`, and add
   the custom domain. This creates one DNS record for `auth` only; existing
   subdomains, portfolio and billing are untouched. Cost ₹0 on free tiers.
5. **Ronee sets the password herself**: open `https://auth.productbyronee.me/login`,
   it shows first-time setup; enter `the admin account` and the password from
   her Secure Vault. Nobody else types or sees it.
6. Verify: reload `/login` (now sign-in mode), sign in, visit any integrated
   app and check the "Admin ✓" badge + full unlock; sign out and confirm the
   paywall returns.
7. Roll the snippet into apps per `INTEGRATION-PLAN.md`, a few at a time,
   verifying each live site after its deploy. Git-connected apps redeploy on
   push; direct-upload apps need a re-upload of their folder/zip.
8. Property site: keep its own auth; Ronee logs in there with her current
   password and changes it to the same vault password in Admin, so one
   password works everywhere. (Optional later: migrate property to this
   service — needs CSP changes, see plan.)

## Integration instructions by app type

- **Static single-file apps with hashed unlock codes** (most apps): add the
  script tag before the app's own script, then on `admin-unlocked` run the
  app's existing unlock path (set its unlocked flag / localStorage key and
  re-render). Do not remove the payment code path — paying customers are
  unaffected.
- **Vite apps (git-connected)**: script tag in `index.html`; in `src/main.js`
  listen for `admin-unlocked` / await `window.__adminReady` and set the same
  state the unlock button sets. Push to GitHub → Cloudflare redeploys.
- **Free / enquiry-only apps**: script tag only (badge + login link), plus hide
  any "Pro enquiry" CTA for admin if present.
- **Apps with a CSP** (property): `script-src` and `connect-src` must allow
  `https://auth.productbyronee.me` before the snippet can load/call. Property
  keeps its own server auth regardless.
- **Future apps**: include the snippet from day one and wire `admin-unlocked`
  to full access. Auto-built apps stay free with no Razorpay until Ronee
  instructs otherwise; the admin rule applies either way.

## Repository Structure

- Source code is organised in this repository (`src/` where applicable, otherwise the static site entry point).
- `tests/` — smoke tests (`node tests/smoke.test.mjs`).
- `.github/` — issue/pull-request templates, CODEOWNERS and CI workflow.

## Contributing, Security and Changelog

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md). Never commit secrets, API keys or personal information; use `.env.example` placeholders only.

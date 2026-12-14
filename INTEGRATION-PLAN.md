# Integration plan — admin bypass for the 28 live app sites

Rule (Ronee, 14 Dec 2026): every existing/future app has admin account
`roneemedhi@gmail.com` with full access, no payments or restrictions.
Password: Secure Vault only, set by Ronee in the auth setup form; never in
code/files/repos. **Nothing below has been edited or deployed yet** — this is
the checked plan awaiting approval. Local sources were grepped 14 Dec 2026.

Shared change for almost every app (call it **SNIPPET**):
`<script src="https://auth.productbyronee.me/admin-check.js"></script>` before
the app's own script, plus wiring `admin-unlocked` / `window.__adminReady` to
the app's existing unlock path. Payment paths stay untouched for customers.
Only property has a CSP, so no other app needs header changes.

Deploy routes: **Git** = GitHub push → Cloudflare Pages auto-redeploy.
**Upload** = re-upload folder/zip via Cloudflare Direct Upload (repo copy in
`~/workspace/github-push/` or `cloudflare-deploy/` must be updated to match).

## A. Already has real server auth — align password only

| App | Local source | Current mechanism | Exact change | Deploy | Risk |
|---|---|---|---|---|---|
| property | `cloudflare-deploy/property-by-ronee/` (`index.html`, `_worker.js`) | Own D1 auth, admin allowlist `roneemedhi@gmail.com`, server-gated paid scenes, Razorpay tiers, strict CSP | No snippet needed for access. Ronee logs in with current password → Admin → change to the vault password, so one password works everywhere. Optional later: add SNIPPET for the badge only, which first requires CSP `script-src`/`connect-src` += `https://auth.productbyronee.me` in `_headers` + page meta. Do **not** replace its server auth with the client snippet. | Upload (auth zip) if CSP/badge done; password change needs no deploy | Medium if CSP touched (can break 3D/payments if wrong — test hard); nil for password-only |

## B. Static single-file apps, hashed unlock code + localStorage (soft gate)

Pattern found by grep: Razorpay link + activation-code entry verified against
a SHA-256 hash in-page, unlocked flag in localStorage. Change for each:
SNIPPET + on `admin-unlocked`, set the same localStorage flag / unlocked state
the code-entry path sets and re-render. ~5 lines each. Risk **low** throughout
(client soft gate unchanged for the public; admin flag only set after the auth
service confirms the session cookie). All deploy by **Upload**, then sync the
repo copy.

| App | Local source | Unlock identifiers found | Notes |
|---|---|---|---|
| remix | `cloudflare-deploy/room-remix/index.html` | `unlock`, locked styles | ₹299/₹999 tiers; admin opens both |
| roadmap | `cloudflare-deploy/product-roadmap-prioritiser/index.html` | `unlock`, `unlocked` | Free ≤6 items; admin unlimited. Has `_headers` (no CSP) — snippet fine |
| interview | `cloudflare-deploy/pm-interview-prep-studio/index.html` | `unlock`, `unlocked` | Free 12 questions; admin full pack. `_headers` has no CSP |
| audit | `cloudflare-deploy/ai-product-audit-scorecard/index.html` | localStorage unlock flag | Admin sees full report view |
| roi | `cloudflare-deploy/ai-feature-roi-calculator/index.html` | `unlockCode`, `showUnlocked`, `lockedPreview` | Call `showUnlocked()` path on admin |
| tracker | `cloudflare-deploy/application-tracker/index.html` | `isUnlocked`, `tryUnlock`, `unlockBtn` | Public template, sample data only — no privacy change |
| flappy | `cloudflare-deploy/flappy-me/index.html` | `unlockForm`, `unlockStatus` | ₹49 supporter unlock; admin bypasses form |
| ats | `cloudflare-deploy/resumematch/index.html` | `resumematchUnlock` | Set same flag on admin |
| shaadi | `cloudflare-deploy/shaadibudget/index.html` | `shaadibudgetUnlock` | " |
| gst | `cloudflare-deploy/gstbill/index.html` | `gstbillUnlock` | " |
| brain | `cloudflare-deploy/braintype/index.html` | `braintypeUnlock` | " |
| rent | `cloudflare-deploy/rentsplit/index.html` | `rentsplitUnlock` | " |
| emi | `cloudflare-deploy/emiplanner/index.html` | `emiplannerUnlock` | " |
| caption | `cloudflare-deploy/captioncraft/index.html` | `captioncraftUnlock` | " |
| study | `cloudflare-deploy/studysprint/index.html` | `studysprintUnlock` | " |
| name | `cloudflare-deploy/namevibe/index.html` | `namevibeUnlock` | " |
| trip | `cloudflare-deploy/tripbudget/index.html` | `tripbudgetUnlock` | " |

## C. Vite apps, git-connected, hashed unlock code (soft gate)

Source in `~/workspace/github-apps/<repo>/`; unlock UI in `index.html`
(`#unlock`, `#unlockBtn`), logic in `src/main.js`. Change: SNIPPET in
`index.html` + in `src/main.js` listen for `admin-unlocked` and set the same
unlocked state/render the button sets. Deploy by **Git** push (public/private
repo as-is; no secrets added). Risk **low**.

| App | Repo folder | Notes |
|---|---|---|
| paycheck | `paycheck-ctc-calculator` | ₹299 tier |
| photokb | `photokb-compressor` | ₹199 tier |
| shagun | `shagun-card-maker` | ₹149 tier |
| billsplit | `billsplit-settle` | ₹199 tier |
| friendquiz | `friendquiz-maker` | ₹149 tier |

## D. Free / enquiry / manual-activation apps — badge + remove friction

| App | Local source | Current mechanism | Exact change | Deploy | Risk |
|---|---|---|---|---|---|
| property2 | `github-apps/property-clone-v2/` | None — fully free, no Razorpay/login (grep clean) | SNIPPET only (badge/login link). Nothing to unlock | Git | Low |
| guwahati30 | `github-apps/guwahati-30-business-sites/` | None gated; ₹9,999 package CTA (Razorpay link) on demo pages | SNIPPET only; optionally hide package CTA for admin | Git | Low |
| agentdesk | `github-apps/agentdesk-dashboard/` | Free; ₹499 Pro enquiry via Razorpay link | SNIPPET + hide Pro enquiry CTA when admin | Git | Low |
| fractional | `cloudflare-deploy/fractional-product-leadership/index.html` | Enquiry-only pricing, nothing gated | SNIPPET only | Upload | Low |
| invite (UtsavLink) | `github-push/utsavlink-invitations/index.html` (zip: `cloudflare-deploy/utsavlink.zip`) | ₹149/₹499/₹999 tiers, manual activation after payment; no unlock-code identifiers found | SNIPPET + on admin enable all themes/features (Signature tier) without activation | Upload | Low–medium: confirm tier-gating code path when editing, test each theme |

Count check: A1 + B17 + C5 + D5 = **28 live app sites** (+ portfolio, which is
not an app; NaamPlay is built but not live — add SNIPPET before any launch).

## Rollout order (after auth service deploy + Ronee setup)

1. Auth service live, Ronee completes setup, verify `/api/admin/me` + badge on one test app (property2 — free, git-connected, zero payment risk).
2. Group C (5 Vite apps, git push each) → verify live unlock + paywall for visitors.
3. Group B (17 static apps, upload each; batch the identical 5-line change, verify a sample of 3 live + spot-check the rest).
4. Group D remainder; invite last (tier logic check).
5. Property: password alignment by Ronee in Admin; badge/CSP only if she wants it.
6. Sync every edited source back to its GitHub repo (100% backup rule); update
   the AI App Building skill so future apps include SNIPPET by default.

## Blockers / approvals needed

- Approval to deploy the auth worker + create D1 `admin-auth` + `auth` subdomain (₹0).
- Ronee to type the vault password into the setup form (and into property Admin).
- Approval per deploy batch above (git pushes + direct uploads are publishing).
- No other blockers found: all 28 sources located locally; no CSP outside property.

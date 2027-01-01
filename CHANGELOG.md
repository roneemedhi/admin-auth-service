# Changelog

## [1.1.0] - 2027-01-01
- SENSITIVE, awaiting explicit deployment approval. Login page presentation only, no auth, session or cookie logic changed.
- AA light and dark login themes with worker-served external theme.js, login.css and login.js; page CSP no longer needs unsafe-inline script or style.
- Known separate issue, not fixed here: the admin identity is still hard-coded in public code and must move to a server-side ADMIN_EMAIL secret set by Ronee in Cloudflare, in its own approved change.

All notable changes to Admin Auth Service are documented here.

## [Unreleased]
- Repository standardisation: documentation, community files, CI and smoke tests.

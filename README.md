# Admin Auth Service

Shared admin sign-in for productbyronee.me apps, so the site owner signs in once and every app can detect the admin session.

🚀 **Live Interactive Demo:** [Launch App](https://auth.productbyronee.me)  
🌐 **Full Executive Portfolio:** [productbyronee.me](https://productbyronee.me)

![Admin Auth Service sign-in page](docs/preview-desktop.jpg)

![Phone preview](docs/preview-phone.jpg)

## Overview

Shared admin sign-in for productbyronee.me apps, so the site owner signs in once and every app can detect the admin session.

## Who it is for

The owner of the productbyronee.me apps, and developers who want a small single-admin sign-in pattern on Cloudflare Workers. There is no public signup.

## Key Capabilities

- One sign-in page at the live domain, with first-time setup and change-password modes
- A small embed snippet each app includes to detect the admin session
- Session cookie scoped to the parent domain, HttpOnly, Secure and SameSite=Lax
- Salted PBKDF2-SHA256 password hashing, only the hash is stored
- Rate limiting on setup, login and change-password attempts
- Generic error messages that do not reveal account state

## Status and notes

Honest limit: client-side admin detection is a convenience unlock for the owner, not content protection for anything that must stay server-gated. No password or secret is stored in this repository.

## Tech Stack

JavaScript on Cloudflare Workers with a D1 database, schema in `schema.sql`, worker in `src/`, tests in `tests/`.

## Quickstart

```bash
git clone https://github.com/roneemedhi/admin-auth-service.git
cd admin-auth-service
npm run check
npm test
```

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first and keep changes focused. Never commit secrets or personal information.

## Licence

MIT, see [LICENSE](LICENSE).

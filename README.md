# andclient Platform

Official website, marketplace API, release feed, crash diagnostic collector, telemetry API, and admin console deployed on Cloudflare Workers + D1 + R2 at **https://aaclient.cc.cd**.

## Features

- Landing page, interactive Marketplace browser, Downloads portal, Docs, and public redacted Crash Summary
- Admin Console (`/admin`) with PBKDF2-SHA256 salted credential verification, HTTP-only session cookies, full crash diagnostics including client IP & geo, telemetry explorer, GitHub Issue publisher, marketplace controls, scoped API tokens, and audit logs
- Automated PR-merge publishing endpoint (`POST /api/v1/marketplace/publish`)
- OpenAPI 3.1 schema at `/api/v1/openapi.json` and registry feed at `/api/v1/marketplace/registry.json`

## Development

```sh
node scripts/bundle-assets.mjs
npm test
npm run typecheck
npx cf deploy --dry-run
```

## License

MIT — Copyright (c) 2026 Unstring.

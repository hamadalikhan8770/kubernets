# app/ — Next.js dashboard (minimal local dev shell)

Current state: **shell only**. A root layout (`app/layout.tsx`), one static
page (`app/page.tsx`) and global CSS exist so the dev server and production
build run locally. There is deliberately **no login, no OIDC client flow, no
API calls and none of the five product modules** — those are Phase 2 work
(IdP selection in `docs/adr/0001-oidc-identity-provider.md`, awaiting owner
approval). The page performs no authentication.

## Run locally

One-command (from the repo root, Windows): `.\scripts\dev.ps1` starts this
dev server at http://localhost:3000 together with PostgreSQL, the Go API and
the AWS Emulator. See `docs/local-development.md`.

Manually:

```bash
cd app
npm install
npm run dev        # http://localhost:3000
npm run build      # production build check
npm run typecheck  # tsc --noEmit
```

`NEXT_PUBLIC_API_BASE_URL` (in the gitignored `app/.env.local`, default
`http://localhost:8080`) is where future frontend features will call the API;
the shell page does not use it yet.

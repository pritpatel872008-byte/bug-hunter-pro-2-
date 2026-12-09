# Bug Hunter Pro

Professional security operations dashboard and authorized security assessment workspace.

## Stack
- Next.js 14 / React 18 / TypeScript
- Supabase Auth with cookie-based SSR sessions
- Supabase Postgres planned for scan history and findings

## Environment
Copy `.env.example` to `.env.local` and provide:
- `NEXT_PUBLIC_SUPABASE_URL`
- `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`
- `NEXT_PUBLIC_SITE_URL` (set after deployment)

Never expose Supabase secret/service-role keys in browser variables.

## Authentication model
This workspace is invite-only. Public sign-up is not exposed in the app. Create/invite allowed accounts from the Supabase Auth dashboard after connecting a project. The app uses server-verified Supabase sessions; scan APIs reject unauthenticated requests. Password reset uses Supabase Auth email recovery and the configured redirect URL.

## Local development
```bash
npm install
npm run dev
```

## Scanning scope and safeguards
- Port assessment checks a fixed list of common TCP ports with bounded concurrency.
- Website assessment performs a non-invasive HTTP response-header review.
- Private/local/reserved IP destinations are rejected by the scanner.
- Users must confirm authorization before a scan request is accepted.
- Scan APIs require a verified signed-in user.
- Do not assess systems without explicit permission.

## Current implementation status
The UI, authentication scaffolding, session guard, TCP port assessment endpoint, passive website-header endpoint, and health endpoint are in the repository. Supabase project credentials, email redirect allow-list, database persistence, code/repository scanners, and full report generation still require configuration or implementation. No scan results are fabricated.

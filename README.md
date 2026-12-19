# CORS & CSP Preflight Lab

**CORS & CSP Preflight Lab** is a TypeScript + Node.js HTTP security policy workbench that simulates browser Fetch CORS preflight (`OPTIONS`) triggers, audits `Access-Control-*` and `Vary` headers for credential conflicts and CDN cache poisoning, parses W3C `Content-Security-Policy` headers to probe concrete third-party resource URLs, and generates copy-ready hardened configs for Express, Nginx, and Traefik.

## Live Preview & Architecture

### Desktop Workspace
![Desktop UI](docs/images/ui-desktop.png)

### Mobile Workspace
![Mobile UI](docs/images/ui-mobile.png)

### System Architecture & Audit Pipeline
![System Logic Flow](docs/images/logic-flow.png)

## Key Engineering Capabilities

1. **Fetch-Spec Preflight Classifier**: Evaluates HTTP method (`GET`/`HEAD`/`POST`), `Content-Type` safelisted values, and non-safelisted headers (such as `Authorization`, `X-Idempotency-Key`, `X-Tenant-Id`) to explain why a browser fires an `OPTIONS` preflight request.
2. **CORS & CDN Cache Auditor**: Detects wildcard `*` + `credentials: "include"` crashes, origin mismatches, missing `Access-Control-Allow-Credentials: true`, omitted `Access-Control-Allow-Headers` (including the rule that `*` never covers `Authorization`), missing `Access-Control-Max-Age`, and dynamic `Access-Control-Allow-Origin` without `Vary: Origin`.
3. **W3C CSP Level 3 Parser & Resource Probe Simulator**: Parses CSP directives (honoring first-directive precedence), audits `'unsafe-inline'`, `'unsafe-eval'`, missing `object-src 'none'`, and missing `frame-ancestors`, and evaluates real resource URLs (`script`, `style`, `connect`, `img`, `frame`, `font`) with `default-src` fallback.
4. **Hardened Patch Generator**: Produces ready-to-paste Express/Node.js middleware, Nginx `add_header` blocks, and Traefik YAML middleware.
5. **Isolated PostgreSQL Persistence**: Auto-runs `migrations/001_init.sql` into dedicated schema `cors_csp_preflight_lab` (`cors_csp_preflight_lab.policy_audits`), with automatic in-memory fallback when offline.

## Local Development

```bash
cp .env.example .env
npm install
npm test
npm run build
npm start
```

Open `http://localhost:8080`.

## Environment Variables

| Variable | Description | Example |
| --- | --- | --- |
| `PORT` | HTTP server port | `8080` |
| `DATABASE_URL` | PostgreSQL connection string (optional; falls back to memory) | `postgresql://user:pass@host:5432/all_projects?sslmode=require` |
| `DB_SCHEMA` | Dedicated PostgreSQL schema name | `cors_csp_preflight_lab` |

## Deployment (GHCR + Dokploy / Docker)

Every push to `main` builds and publishes a `linux/amd64` container image via `.github/workflows/build.yml`:

```bash
docker run -d -p 8080:8080 \
  -e PORT=8080 \
  -e DB_SCHEMA=cors_csp_preflight_lab \
  -e DATABASE_URL="postgresql://..." \
  ghcr.io/yhprojects02/cors-csp-preflight-lab:latest
```

On Dokploy, create a Docker application pointing to `ghcr.io/yhprojects02/cors-csp-preflight-lab:latest`, expose port `8080`, inject your runtime environment variables, and bind your domain.

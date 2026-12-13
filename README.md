# NexGuard — Cyber Security Suite

Beyond Cybersecurity. Towards Complete Information Security.

## Project Status

| Phase | Scope | Status |
|-------|-------|--------|
| Phase 0 | Requirements and architecture | ✅ Complete |
| Phase 1 | Cyber foundation (auth, RBAC, tenants, assets, audit, Docker) | ✅ Complete |
| Phase 2 | Network discovery and vulnerability assessment | 🚧 In progress (Nmap discovery + exposure risk scoring) |
| Phase 3 | Network penetration testing management | 🚧 In progress (engagement, scope, evidence workflow) |
| Phases 4–10 | Web testing, AI analysis, GRC, SOC, physical, integration, hardening | ⏳ Not started |

The platform is planned as three independently deployable products:

1. **Cyber Security Suite** — primary focus (this repository).
2. **Physical Security Suite** — ESP32/MQTT platform (Phase 8).
3. **Security Intelligence & Integration Add-on** — optional cyber-physical connector (Phase 9).

The full requirements, threat model, AI principles, and roadmap are in
[`NEXGUARD_PROJECT_INITIATION_AND_ARCHITECTURE.md`](NEXGUARD_PROJECT_INITIATION_AND_ARCHITECTURE.md).

## Technology Stack

| Component | Technology |
|-----------|------------|
| Backend | Python 3.12, FastAPI |
| Frontend | Vue.js 3, TypeScript, Vite |
| Database | PostgreSQL 15 |
| ORM / migrations | SQLAlchemy 2, Alembic |
| Authentication | JWT access + refresh tokens |
| Authorization | Role-based permissions + tenant isolation |
| Containerization | Docker / Docker Compose |

## Quick Start (Docker Compose)

```bash
docker-compose up -d --build
```

A one-shot `migrate` container applies `alembic upgrade head` before the API and
worker start, so they never race each other on schema changes. Then bootstrap the
first tenant and administrator (all arguments are required):

```bash
docker-compose exec backend python scripts/bootstrap_admin.py \
  --tenant-name "Acme Security" \
  --tenant-slug "acme" \
  --email "admin@acme-security.com" \
  --username "admin" \
  --password "change-this-development-password"
```

Bootstrap provisions the standard roles and permissions for the new tenant.
For an existing tenant upgraded from an earlier version, seed them explicitly:

```bash
docker-compose exec backend python scripts/seed_rbac.py --tenant-slug acme
```

Process one pending authorized Nmap job (use `--check` first to confirm the
binary is available in the worker image):

```bash
docker-compose exec backend python -m app.workers.scan_worker --check
docker-compose exec backend python -m app.workers.scan_worker --once
```

Run the test suite:

```bash
docker-compose exec backend python -m pytest -q
```

Access points:

- API: <http://localhost:8000>
- OpenAPI/Swagger: <http://localhost:8000/api/v1/docs>
- Frontend: <http://localhost:5173>

The scan worker runs continuously in Compose and polls for pending jobs.

PostgreSQL data is kept in the `nexguard_postgres_data` volume. `docker compose
down` stops the stack but preserves data; add `-v` only when you intend to reset
the database (this also removes the bootstrapped administrator).

## Local Development

### Backend

```bash
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt

copy .env.example .env
# Point DATABASE_URL at PostgreSQL, then:
alembic upgrade head

python scripts/bootstrap_admin.py \
  --tenant-name "Acme Security" \
  --tenant-slug "acme" \
  --email "admin@acme-security.com" \
  --username "admin" \
  --password "change-this-development-password"

uvicorn app.main:app --reload
```

The Alembic revisions target PostgreSQL, so migrate against a running
PostgreSQL instance. For a quick local-only run without PostgreSQL, set
`DATABASE_URL=sqlite:///./nexguard_dev.db` and create the schema once with:

```bash
python -c "import app.models; from app.db.session import Base, engine; Base.metadata.create_all(bind=engine)"
```

Do not use SQLite for shared or production deployments.

Run a single scan job or poll continuously:

```bash
python -m app.workers.scan_worker --check
python -m app.workers.scan_worker --once
python -m app.workers.scan_worker --interval 10
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The dev server proxies `/api` to `http://localhost:8000`. Set
`VITE_PROXY_TARGET` when the API is elsewhere (Compose sets it to
`http://backend:8000`).

## Security Model

### Authentication

- `POST /api/v1/auth/login` returns an access token and a refresh token.
- Access tokens carry `type: "access"`; refresh tokens carry `type: "refresh"`.
- Protected endpoints reject refresh tokens presented as access tokens.
- Password hashing uses bcrypt. Passwords are limited to 72 bytes.
- Inactive users cannot authenticate or use existing tokens.
- Failed and successful logins are written to the audit log.
- Optional TOTP multi-factor authentication per user (RFC 6238, 6 digits,
  30-second period). MFA is disabled until the user confirms the enrolled
  secret with a valid code.

### Authorization and Tenant Isolation

Two independent layers are enforced in `backend/app/core/access.py`:

1. **RBAC** — a role grants permissions on `resource`/`action` pairs.
   `manage` and `*` imply every action.
2. **Tenant isolation** — non-superusers can only read and modify records in
   their own tenant. Cross-tenant writes return `403`; cross-tenant reads
   return `404` so record existence is not leaked.

Standard roles and permissions are defined in
`backend/app/services/rbac_seed.py` and applied by the bootstrap and
`seed_rbac.py` scripts:

| Role | Typical capabilities |
|------|----------------------|
| Organization Admin | Manage tenants (own), users, roles, permissions, assets, scans, findings, pentests, audit logs |
| Security Analyst | Manage assets, authorized scans, pentest engagements; triage findings |
| SOC Analyst | Read assets/scans/pentests; triage findings; read audit logs |
| GRC Officer | Read assets, users, findings, pentests |
| Risk Manager | Read assets, users, findings, pentests |
| Auditor | Read-only across all resources |
| Developer | Read assets, users, findings |

Superusers bypass RBAC and tenant scoping. Only superusers can create/delete
tenants or grant `is_superuser`. Tenant-scoped administrators cannot modify
superusers, escalate themselves, or assign roles from another tenant.

### Multi-Factor Authentication

TOTP support is dependency-free (`backend/app/core/mfa.py`):

1. `POST /api/v1/auth/mfa/setup` — returns a base32 secret and an
   `otpauth://` URI for authenticator apps. MFA stays disabled.
2. `POST /api/v1/auth/mfa/enable` with `{"code": "123456"}` — enables MFA.
3. `POST /api/v1/auth/mfa/disable` with `{"password": "...", "code": "..."}`
   — verifies both factors before disabling.

Once enabled, `POST /api/v1/auth/login` must include the current code in the
`X-MFA-Code` header. Missing or invalid codes return `401` and are audited.
The TOTP secret is stored in the user record; protect the database and take a
backup of it as you would any authentication secret.

### Audit Logging

`AuditMiddleware` records every state-changing API request (`POST`, `PUT`,
`PATCH`, `DELETE`) with:

- actor user and tenant (resolved from the bearer token),
- action and resource derived from the method and path,
- HTTP status (including failed/denied attempts),
- client IP address and user agent,
- structured details (method, path, status code).

Login and token-refresh outcomes are audited explicitly inside their endpoints,
including failed attempts that cannot be attributed to a tenant. Audit writes
never break the request that triggered them.

### Rate Limiting

`RateLimitMiddleware` applies per-client-IP budgets:

- authentication endpoints (`/api/v1/auth/*`): `AUTH_RATE_LIMIT_REQUESTS`
  (default 10) per window,
- other API endpoints: `RATE_LIMIT_REQUESTS` (default 120) per window,
- window size: `RATE_LIMIT_WINDOW_SECONDS` (default 60).

Exceeding a budget returns `429` with `Retry-After`. The bucket store is
in-memory and therefore per API process; use Redis or an API gateway when
running multiple replicas.

### Authorized Scanning

- Targets must be registered with a non-empty `authorization_reference`.
- Scan execution is separate from API requests: the API only queues jobs.
- The worker claims jobs atomically (`FOR UPDATE SKIP LOCKED` on PostgreSQL),
  so multiple workers do not execute the same job.
- Jobs left `running` by a crashed worker are failed after
  `SCAN_STALE_MINUTES` (default 30).
- Target strings are validated against a restricted character set and passed
  to `nmap` without a shell.
- Nmap runs with service detection (`-sV`); raw XML and normalized host/service
  observations are stored.
- Each open-port observation becomes an **informational, unverified**
  exposure finding. It is never treated as proof of a vulnerability.
- Findings are linked to assets by exact `network_identifier` within the same
  tenant only. When a target is registered by hostname, Nmap reports the
  resolved address, so the scan target value is used as a fallback identifier.
  Analyst triage records review metadata without altering evidence.

### Exposure Risk Scoring

Each open-port finding receives an explainable 0–100 **exposure risk** score in
`backend/app/services/risk_assessment.py`:

- service/port sensitivity (for example Telnet/SMB/RDP outrank HTTPS),
- asset criticality (`low` … `critical`),
- asset classification (`public` … `restricted`),
- whether the service disclosed a product/version.

The score and level are stored on the finding together with a JSON
`risk_factors` explanation. This is **not** a CVSS or vulnerability rating; the
finding remains `informational` severity and `unverified` until an analyst
reviews it. CVE/CVSS/EPSS/KEV enrichment is the remaining Phase 2 work.

### Penetration Test Management

Phase 3 is implemented as a controlled management workflow, aligned with the
architecture principle that tooling and AI never perform autonomous
exploitation:

- engagements require a written `authorization_reference` and explicit scope,
- rules of engagement, authorized-by, client contact, and test window are
  recorded,
- each manual test step stores technique, target, status, severity, evidence,
  remediation, tester, and timestamps,
- closed engagements reject new test steps,
- all records are tenant-scoped, RBAC-protected, and audited.

NexGuard does not automatically exploit targets. Authorized human testers use
their approved tools and record the results here; reporting, retesting, and
validation workflows remain.

## API Endpoints

### Authentication
- `POST /api/v1/auth/login` — obtain access and refresh tokens (`X-MFA-Code` when enabled)
- `POST /api/v1/auth/refresh` — rotate tokens
- `GET /api/v1/auth/me` — current user
- `POST /api/v1/auth/mfa/setup` — generate a TOTP secret
- `POST /api/v1/auth/mfa/enable` — confirm and enable MFA
- `POST /api/v1/auth/mfa/disable` — disable MFA (password + code)

### Tenants
- `GET /api/v1/tenants/` — list visible tenants
- `POST /api/v1/tenants/` — create a tenant and provision roles (superuser)
- `GET /api/v1/tenants/{id}` — get a tenant
- `PUT /api/v1/tenants/{id}` — update a tenant
- `DELETE /api/v1/tenants/{id}` — delete an empty tenant (superuser)

### Users
- `GET /api/v1/users/` — list users in the tenant
- `POST /api/v1/users/` — create a user
- `GET /api/v1/users/{id}` — get a user
- `PUT /api/v1/users/{id}` — update a user (including password)
- `DELETE /api/v1/users/{id}` — delete a user without scan history

### Roles and Permissions
- `GET|POST /api/v1/roles/`
- `GET|PUT|DELETE /api/v1/roles/{id}`
- `GET|POST /api/v1/permissions/`
- `GET|PUT|DELETE /api/v1/permissions/{id}`

### Assets
- `GET /api/v1/assets/` — list assets (optional `tenant_id` for superusers)
- `POST /api/v1/assets/` — create an asset
- `GET /api/v1/assets/{id}` — get an asset
- `PUT /api/v1/assets/{id}` — update an asset
- `DELETE /api/v1/assets/{id}` — delete an asset (findings keep their evidence)

### Authorized Scans
- `GET /api/v1/scans/targets` — list authorized targets
- `POST /api/v1/scans/targets` — register an authorized target
- `GET /api/v1/scans/jobs` — list scan jobs
- `POST /api/v1/scans/jobs` — queue a pending scan job
- `GET /api/v1/scans/jobs/{id}/observations` — list normalized observations

### Findings
- `GET /api/v1/findings/` — list tenant-scoped findings
- `PATCH /api/v1/findings/{id}` — update status, severity, confidence, and notes

### Penetration Tests
- `GET|POST /api/v1/pentests/engagements` — list/create authorized engagements
- `GET|PUT /api/v1/pentests/engagements/{id}` — engagement detail/update status
- `GET|POST /api/v1/pentests/engagements/{id}/tests` — list/record test steps
- `PATCH /api/v1/pentests/tests/{id}` — record result, evidence, and remediation

### Audit Logs
- `GET /api/v1/audit/` — list audit logs
- `GET /api/v1/audit/{id}` — get an audit log

### System
- `GET /health`
- `GET /`
- `GET /api/v1/openapi.json`, `/api/v1/docs`, `/api/v1/redoc`

## Project Structure

```
nexguard/
├── docker-compose.yml
├── README.md
├── NEXGUARD_PROJECT_INITIATION_AND_ARCHITECTURE.md
├── backend/
│   ├── Dockerfile                 # includes nmap
│   ├── requirements.txt
│   ├── .env.example
│   ├── alembic.ini
│   ├── alembic/versions/          # 001 … 012
│   ├── app/
│   │   ├── main.py                # middleware + routers
│   │   ├── api/v1/
│   │   │   ├── api.py
│   │   │   └── endpoints/         # auth, tenants, users, roles, permissions,
│   │   │                          # assets, audit, scans, findings, pentests
│   │   ├── audit/
│   │   │   ├── middleware.py      # state-changing request audit
│   │   │   └── service.py         # record_audit
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   ├── security.py        # bcrypt + typed JWTs
│   │   │   ├── mfa.py             # dependency-free TOTP
│   │   │   ├── dependencies.py    # get_current_user
│   │   │   ├── access.py          # RBAC + tenant-scope helpers
│   │   │   └── rate_limit.py
│   │   ├── db/session.py
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   │   ├── nmap_scanner.py    # claim, execute, recover, normalize
│   │   │   ├── risk_assessment.py # explainable exposure-risk scoring
│   │   │   ├── finding_ingestion.py
│   │   │   └── rbac_seed.py
│   │   └── workers/scan_worker.py
│   ├── scripts/
│   │   ├── bootstrap_admin.py
│   │   └── seed_rbac.py
│   └── tests/                     # access control, auth, audit, rate limit,
│                                  # RBAC seeding, scans, Nmap, risk, pentests
└── frontend/
    ├── Dockerfile
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── App.vue                # navigation, user menu, logout
        ├── main.ts
        ├── router/index.ts
        ├── services/api.ts        # typed fetch client + ApiError
        └── views/                 # Dashboard, Assets, Scans, Findings,
                                   # Pentests, Users, Tenants, Login
```

## Configuration

Key backend environment variables (see `backend/.env.example`):

| Variable | Default | Purpose |
|----------|---------|---------|
| `DATABASE_URL` | PostgreSQL URL | SQLAlchemy connection |
| `SECRET_KEY` | development value | JWT signing key — change in production |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | 30 | Access token lifetime |
| `REFRESH_TOKEN_EXPIRE_DAYS` | 7 | Refresh token lifetime |
| `AUDIT_LOG_ENABLED` | `True` | Enable audit middleware |
| `RATE_LIMIT_ENABLED` | `True` | Enable rate limiting |
| `RATE_LIMIT_REQUESTS` | 120 | General requests per window |
| `AUTH_RATE_LIMIT_REQUESTS` | 10 | Auth requests per window |
| `RATE_LIMIT_WINDOW_SECONDS` | 60 | Window size |
| `SCAN_TIMEOUT_SECONDS` | 600 | Nmap job timeout |
| `SCAN_STALE_MINUTES` | 30 | Recover jobs stuck in `running` |

## Testing

```bash
cd backend
python -m pytest -q
```

The suite uses an isolated SQLite database per test and covers:

- tenant isolation across assets, users, tenants, roles, permissions, scans,
  findings, and audit logs,
- RBAC permission enforcement and superuser bypass,
- typed access/refresh tokens and inactive-user rejection,
- MFA enrollment, code confirmation, login enforcement, and disabling,
- audit logging for successful, denied, and failed-login requests,
- rate limiting,
- idempotent RBAC seeding,
- Nmap execution, worker claim, stale-job recovery,
- exposure-risk thresholds and factor explanations,
- pentest engagement scope, tenant isolation, and evidence workflow.

Frontend type-check and production build:

```bash
cd frontend
npm run build
```

## Production Readiness

The application-level foundation is in place, but a commercial service still
needs the following before customer production use:

### Vulnerability intelligence and scanning
- **OpenVAS/Greenbone integration** and CVE/CVSS/EPSS/KEV enrichment (Phase 2
  remainder). Exposure scoring currently uses service and asset context only.
- Scheduled, resumable, and policy-based scans; asset discovery/import; scan
  quotas per tenant; network-layer scope enforcement and scan egress isolation.
- Remediation tracking, retesting, and SLA/exception workflows.

### Penetration-test management
- Report generation and export, finding validation/retest, evidence attachments,
  client portal, signed authorization, and tester competency records.
- Optional Burp Suite import and web/API testing projects (Phase 4).

### Platform and application security
- TLS termination, secrets manager, encrypted TOTP secrets, and database
  row-level security as defense in depth.
- Refresh-token rotation with reuse detection and server-side revocation/logout,
  password policy and lockout, MFA recovery codes, SSO/SAML/SCIM.
- CSRF/CSP and security headers, dependency/container scanning, SBOM, and
  third-party penetration testing of NexGuard itself.

### Reliability and operations
- A real job queue and scheduler (Celery/RQ + Redis), retries/backoff,
  dead-letter handling, and horizontal worker scaling.
- Metrics, tracing, structured log aggregation, alerting, readiness probes,
  graceful shutdown, migrations strategy, HA PostgreSQL, backups/PITR, and
  disaster-recovery drills.
- CI/CD with staging/production separation, infrastructure as code, and load and
  end-to-end tests.

### Commercial and compliance
- Immutable audit retention/export, data residency, DPIA/GDPR handling, and
  SOC 2/ISO 27001 evidence.
- Tenant onboarding, billing, SLAs/support, API versioning, and customer
  documentation.

### Later phases
- Web/API testing (Phase 4), AI analysis (Phase 5), GRC (Phase 6), SOC/Wazuh
  (Phase 7), physical security (Phase 8), and integration (Phase 9).

## Next Steps

1. Start the stack with `docker-compose up -d --build`.
2. Bootstrap the admin, log in, and review tenants, users, and assets.
3. Verify Nmap inside the backend container:
   `docker-compose exec backend python -m app.workers.scan_worker --check`
   (or `docker-compose exec backend nmap --version`).
4. Register an authorized target, queue a scan, and run the worker:
   `docker-compose exec backend python -m app.workers.scan_worker --once`.
5. Triage findings and review their exposure-risk score and factors.
6. Create a pentest engagement with a written authorization reference and
   record manual test evidence.
7. Proceed to the remaining Phase 2 work (OpenVAS and CVE/CVSS/EPSS
   normalization).

## License

Proprietary — NexGuard Project

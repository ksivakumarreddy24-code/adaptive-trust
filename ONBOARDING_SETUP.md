# AdaptiveTrust onboarding and investor-demo setup

This update adds the organisation application fields and tenant suspension state and explicit user rejection state, plus the three onboarding screens:

- `/apply-organisation` — public organisation application.
- `/platform-admin` — separate Platform Super Admin login, application review, approve/reject, and suspend/reactivate controls.
- `/accept-invitation` — first Organisation Admin invitation acceptance and first-browser activation.

The existing hospital dashboard remains at `/`.

## Database migration

Migration `014_organisation_domain_status.sql` adds `organisation_applications.domain`, `organisations.domain`, and `organisations.is_active`. `015_user_access_rejection.sql` adds explicit pending/approved/rejected user-access state so an Organisation Admin can reject requests without deleting user records. It is additive and does not drop or truncate existing data.

The existing project has migrations `001` through `013`. For an already-upgraded database that has applied `013`, apply `014` and `015`. For a fresh database, apply the existing migrations in numeric order `001` through `015` after creating the baseline schema as described in the project's README. Do not rerun non-idempotent migrations on a database where they have already been applied.

From Git Bash at the repository root, for the test database:

```bash
for f in Database/migrations/*.sql; do
  echo "Reviewing $f"
  psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f "$f" || break
done
```

For an existing database that already has migrations `001`–`013`, apply these migrations in order:

```bash
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/014_organisation_domain_status.sql
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/015_user_access_rejection.sql
```

If the existing database has only reached migration `012`, first apply `013_organisation_onboarding.sql`, then `014` and `015`:

```bash
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/013_organisation_onboarding.sql
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/014_organisation_domain_status.sql
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/015_user_access_rejection.sql
```

Use the equivalent `-d adaptivetrust` commands only after the test database succeeds and a verified main-database backup exists. Check the existing schema before selecting a branch; the project does not maintain a migration-history table.

Only after testing and taking a verified backup, apply the migration to the main database:

```bash
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust -v ON_ERROR_STOP=1 -f Database/migrations/014_organisation_domain_status.sql
psql -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust -v ON_ERROR_STOP=1 -f Database/migrations/015_user_access_rejection.sql
```

The bundled `Backend/apply_migration.py` is also available; by default it refuses to run against anything except `adaptivetrust_test`. Do not use `--i-have-a-backup` until you have made and checked a backup.

## Backend configuration (Backend/.env)

Create `Backend/.env` from `Backend/.env.example`. Keep this file local and never commit it. Configure:

- `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` — PostgreSQL connection. Use `adaptivetrust_test` while testing.
- `EMAIL_OTP_SECRET` — a random secret of at least 32 characters, used to HMAC OTP values.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, `SMTP_USE_SSL` — real SMTP delivery. For Gmail, use an App Password where the account supports it; do not use the normal account password.
- `PLATFORM_ADMIN_BOOTSTRAP_SECRET` — random value of at least 32 characters, used once to create the first Platform Super Admin.
- `FRONTEND_BASE_URL` — e.g. `http://localhost:5173`, used to construct invitation links.
- `GEOIP_DATABASE_PATH` — optional MaxMind GeoIP City database path.

Generate secrets locally in Git Bash:

```bash
openssl rand -hex 32
```

Generate separate random values for `EMAIL_OTP_SECRET` and `PLATFORM_ADMIN_BOOTSTRAP_SECRET`. Never paste secret values into chat, source files, or logs. If SMTP variables are missing or SMTP rejects the connection, the API returns a delivery failure; it does not report a false success.

## Create the first Platform Super Admin

Start the backend and call the bootstrap endpoint once. Replace the placeholders locally; do not share the request containing the bootstrap secret or password.

```bash
curl -X POST http://127.0.0.1:8000/platform/bootstrap \
  -H "Content-Type: application/json" \
  -d '{"bootstrap_secret":"YOUR_PLATFORM_ADMIN_BOOTSTRAP_SECRET","full_name":"Platform Admin","email":"admin@example.org","password":"A-unique-password-of-at-least-12-chars"}'
```

The bootstrap endpoint refuses to create another platform admin after the first one exists. Thereafter sign in at `http://localhost:5173/platform-admin`.

## Run locally on Windows / Git Bash

Backend (from the repository root):

```bash
cd Backend
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Frontend in a second Git Bash terminal:

```bash
cd Frontend
npm ci
npm run lint
npm run build
npm run dev
```

Vite must proxy `/api` to the FastAPI backend as configured in `vite.config.js`. Open the local URL Vite prints.

## End-to-end organisation onboarding

1. Open `/apply-organisation` and submit the organisation, domain, official contact, location and nominated first admin details.
2. Sign in at `/platform-admin` and review the pending application.
3. Approve it. The backend creates the organisation UUID and customer-facing `AT-...` code, persists only a SHA-256 hash of the one-use invitation token, and sends the invitation email.
4. The first admin opens the emailed invitation. The invitation is valid for three days and is accepted once. Acceptance creates the first organisation admin and activates the invitation-bound browser device without circular approval.
5. The first admin signs in using the organisation code and invited email. Enrol MFA according to the organisation's security policy, then keep MFA enabled before requiring it for all users.
6. Subsequent staff register with a self-registerable role; the organisation admin approves their access and devices. An organisation code never grants admin privileges.

Invitation links put the token in the URL fragment (`#token=...`) so the token is not sent as part of the HTTP request URL. The server stores only its hash.

## SMTP / OTP troubleshooting

Browser enrollment OTPs are sent only after a valid active user's credentials are verified. The API stores a keyed hash, applies a 10-minute expiry, a 60-second resend cooldown, a maximum of five requests per hour and a maximum of five verification attempts. SMTP errors remove the pending OTP and return HTTP 503. Check the SMTP provider's host, port, username, app password, sender address, TLS mode and provider-side account restrictions. No development-mode OTP is returned by the production API.

## Five-minute investor demo sequence

- **0:00–0:40** — Submit a new organisation application at `/apply-organisation`.
- **0:40–1:20** — In `/platform-admin`, show the pending application and approve it. Point out the generated organisation code and email invitation.
- **1:20–2:00** — Accept a previously delivered invitation as the nominated admin; show first-browser activation. For a timed demo, prepare this stage beforehand but keep the live onboarding route available.
- **2:00–2:50** — Sign in as Organisation Admin; show pending user access and device approval/revocation.
- **2:50–3:40** — Sign in as an approved Doctor/Nurse and show the hospital dashboard and protected records.
- **3:40–4:40** — Trigger an existing security simulator scenario and show the recorded risk score, decision and security event.
- **4:40–5:00** — Explain tenant boundaries, session/device proof, and limitations honestly.

No demo accounts were created in this handoff. To create a fresh isolated hospital demo in `adaptivetrust_test`, run `python seed_hospital_test.py` from `Backend` after migrations; it prompts you to set passwords, prints the generated organisation code, and writes device private keys to the ignored local `Backend/demo_secrets/hospital_demo_test.json`. Do not upload that generated file. The main-database seeder `seed_hospital_demo.py` is deliberately separate and should not be used for automated testing. Use only seeded demo/test data you control. No customer, revenue, certification, regulatory compliance, or production security claim is implied by this demonstration. IP geolocation is approximate city/country information; QR check-in is the initial indoor-location mechanism. Do not describe BLE, iris recognition, camera identity verification, or trained ML detection as production features unless separately implemented and verified.

## Validation status of this packaged update

- Python source compilation: passed.
- Frontend ESLint: passed with 0 errors and 0 warnings after the portal additions.
- Focused backend unit tests that do not require PostgreSQL: 53 passed.
- Full backend integration suite: not run to completion in this execution environment because the Linux runtime does not have the PostgreSQL driver (`psycopg`) installed and no PostgreSQL test server is available here. Existing API tests include a safety check that refuses to run against any database other than `adaptivetrust_test`.
- Frontend production build: not verified here. The uploaded `node_modules` has only the Windows Rolldown native binding, while this execution environment is Linux; the missing Linux optional binding could not be downloaded because network access is unavailable. Run `npm ci && npm run build` on your Windows machine.
- Database migration and live SMTP delivery: not executed here. Apply and verify `014` against `adaptivetrust_test`, and configure real SMTP credentials locally before demonstrating email delivery.

This is a tested source update, not a claim that live PostgreSQL, SMTP, or production deployment has been validated in this environment.


## Password reset and first-time Platform Admin setup

1. Apply `Database/migrations/016_password_reset_and_public_rate_limits.sql` after migration 015.
2. Configure the SMTP variables listed in `Backend/.env.example` and set `PASSWORD_RESET_BASE_URL` to the public `/reset-password` frontend URL.
3. Open `/platform-admin`. If no Platform Admin exists, the page shows the one-time setup form. Enter the `PLATFORM_ADMIN_BOOTSTRAP_SECRET` from the backend environment; do not share or commit it.
4. After the first Platform Admin is created, the setup form is no longer available. Sign in normally.
5. Tenant users can use **Forgot password?** from the organisation login page; they must provide their organisation code and email. Platform admins can use the same flow from `/platform-admin`.

Reset links expire after 20 minutes, can be used once, and revoke the account's existing sessions after a successful password change. If email delivery fails, check SMTP configuration and server logs; the public response intentionally does not reveal whether an account exists.

## Organisation role and branding management

Organisation administrators with the appropriate `roles.view`, `roles.manage`, `org.view`, and `org.settings.manage` permissions can open **Role management** and **Organisation settings** in the dashboard. The backend remains authoritative: it rejects permissions the current administrator does not hold and prevents removing the last active role manager.

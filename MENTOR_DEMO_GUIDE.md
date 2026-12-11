# AdaptiveTrust — Mentor Demo Guide

## What this build includes

This review build groups the implementation through Batch 7:

- Multi-tenant hospital dashboard with overview, devices and sessions.
- Unified security intelligence: events, analytics and alerts.
- Global location map and organisation building/floor/zone management.
- Temporary QR location check-in flow.
- Organisation security policies:
  - Require MFA for all active users.
  - Require administrator device approval.
  - Idle timeout and absolute session lifetime.
  - Monitor, challenge and restrict risk thresholds.
  - Policy change history.
- Login MFA verification using the 6-digit authenticator code.
- Organisation policy enforcement in login, MFA session creation, gateway session checks and risk decisions.
- React hook-order correction and removal of duplicate API helper exports.

## Important before the demo

**Apply migration 007 to `adaptivetrust_test` only before starting the updated backend.**

The login flow now loads the organisation policy. If the policy tables do not exist, login will fail. Do not apply this migration to the main `adaptivetrust` database until the test workflow has been reviewed.

In pgAdmin:
1. Connect to PostgreSQL.
2. Select the `adaptivetrust_test` database.
3. Open Query Tool.
4. Open and execute `Database/migrations/007_organisation_security_policies.sql`.
5. Confirm these tables exist:
   - `organisation_security_policies`
   - `organisation_policy_audit`

Do not reset or reseed either database.

## Backend setup

Use the existing `Backend/.env` on your own computer. Do not share it or commit it.

The safe variable template is `Backend/.env.example`. Make sure your local database configuration points to the test database for this demo.

From Git Bash:

```bash
cd Backend
source venv/Scripts/activate
DB_NAME=adaptivetrust_test uvicorn main:app --reload
```

Backend API documentation:

```text
http://127.0.0.1:8000/docs
```

## Frontend setup

Create `Frontend/.env.local` from `Frontend/.env.example` and set `VITE_ORGANISATION_ID` to the hospital demo organisation UUID in `adaptivetrust_test`.

From a second Git Bash terminal:

```bash
cd Frontend
npm ci
npm run dev
```

Open the local Vite URL printed in the terminal.

`node_modules` is intentionally excluded from this source ZIP. Install dependencies on the Windows machine with `npm ci`; do not reuse a `node_modules` directory copied from another operating system.

## Suggested mentor walkthrough

1. Sign in with the existing hospital demo administrator and its approved device.
2. Show the command-centre overview: sessions, devices and security activity.
3. Open **Security intelligence** to show risk analytics, event filters and alerts.
4. Open **Global location map** and **Location management** to show the geographic and QR-based indoor location model.
5. Open **Security policies**:
   - Change the idle timeout and absolute session duration.
   - Adjust risk thresholds while keeping them in increasing order.
   - Save and show the audit history.
6. Demonstrate MFA login using an account that has already enrolled an authenticator.

### MFA safety

Do not switch on **Require MFA for all active users** until every active user has enrolled. The backend now rejects that policy change if any active user has not enrolled, preventing an organisation-wide login lockout.

### Device approval

When device approval is required, only active/approved devices can authenticate. If the setting is disabled, pending devices may authenticate; revoked devices remain blocked.

## Validation status for this handover

- Backend Python source: `compileall` passed.
- Frontend ESLint: 0 errors, 0 warnings.
- A full Vite production build was not verified in this Linux review environment because the uploaded `node_modules` contained Windows-specific native dependencies. Run `npm ci` and `npm run build` on the Windows development machine.
- Database migration and live API integration have not been run as part of preparing this ZIP. Complete those against `adaptivetrust_test` before the mentor demonstration.

## Security and packaging notes

This review ZIP intentionally excludes `.env` files, private demo keys, database files, backups, GeoIP database files, `.git` history and `node_modules`. Keep those local and out of source control.

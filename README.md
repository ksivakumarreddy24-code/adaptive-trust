# AdaptiveTrust — Continuous Session Security Platform

**A healthcare-first Zero-Trust Security Gateway that continuously evaluates access to protected application resources.**

AdaptiveTrust is a security platform prototype designed around one principle:

> Successful login should not mean permanent trust.

Traditional authentication verifies a user at login. AdaptiveTrust adds another layer: it evaluates the user's session, registered device, request context and security signals when they access protected resources.

The project currently demonstrates this approach through a hospital-themed application with administrator, doctor and nurse workflows.

**Project status:** Working prototype / MVP foundation  
**Primary use case:** Healthcare application access security  
**Repository:** https://github.com/ksivakumarreddy24-code/adaptive-trust

---

## Table of Contents

1. [The Problem](#1-the-problem)
2. [Our Approach](#2-our-approach)
3. [Key Features](#3-key-features)
4. [How AdaptiveTrust Works](#4-how-adaptivetrust-works)
5. [Hospital Demonstration](#5-hospital-demonstration)
6. [Technology Stack](#6-technology-stack)
7. [Architecture](#7-architecture)
8. [Project Structure](#8-project-structure)
9. [Database Design](#9-database-design)
10. [Installation](#10-installation)
11. [Environment Configuration](#11-environment-configuration)
12. [Database Setup and Migrations](#12-database-setup-and-migrations)
13. [Running the Application](#13-running-the-application)
14. [API Documentation](#14-api-documentation)
15. [Security and Risk Evaluation](#15-security-and-risk-evaluation)
16. [Location Intelligence](#16-location-intelligence)
17. [Testing](#17-testing)
18. [Current Limitations](#18-current-limitations)
19. [Roadmap](#19-roadmap)
20. [Security Notice](#20-security-notice)
21. [Contributing](#21-contributing)
22. [Project Vision](#22-project-vision)

---

## 1. The Problem

Authentication systems generally establish a user's identity when they log in. After authentication, many applications continue to trust the session until it expires or the user logs out.

But the security situation can change after login.

For example:

- A session token may be stolen.
- A registered device may be revoked.
- A user account may become inactive.
- An unusual network or location context may appear.
- A sensitive resource may be accessed under suspicious circumstances.
- An administrator may need to investigate or terminate an active session.

A successful login does not guarantee that every later request is safe.

This is particularly important in healthcare environments, where applications contain sensitive patient and clinical information.

**The central problem:** How can an application continuously evaluate whether an existing session should still be trusted?

## 2. Our Approach

AdaptiveTrust introduces a security gateway between an authenticated user and protected application resources.

It combines:

- User authentication
- Device registration and approval
- Cryptographic device challenges
- Server-side session management
- Multi-factor authentication
- Request-context evaluation
- Adaptive risk scoring
- Organisation-level access policies
- Security-event monitoring
- Administrative session and device controls

Rather than relying exclusively on the initial login, the gateway evaluates protected access requests and applies the configured security policy.

AdaptiveTrust is designed to integrate with applications through protected routes and APIs. It does not automatically protect every application installed on a device.

## 3. Key Features

### 3.1 Authentication and Account Security

- Password-based authentication.
- Argon2 password hashing.
- Organisation-aware user accounts.
- User activation and access-state checks.
- Role-based access control.
- Password-reset workflow.
- Login rate limiting.
- Multi-factor authentication using TOTP.

### 3.2 Device Trust

- Device registration.
- Device approval and revocation.
- Device status tracking.
- Cryptographic challenge-response verification using Ed25519.
- Challenge expiration.
- One-time challenge verification.
- Protection against replaying previously used challenges.

A user account and a device are separate security entities. Having a valid account does not automatically mean that every device is trusted.

### 3.3 Session Management

- Server-side session records.
- Hashed session-token storage.
- Session expiration.
- Session activity tracking.
- Session revocation.
- Device-to-session association.
- Protected-resource session validation.

### 3.4 Adaptive Security Gateway

The gateway evaluates protected application requests before they reach protected resources.

It checks relevant session, user, device and risk information and records the resulting security decision.

### 3.5 Security Monitoring

The administrative interface provides security information such as:

- Security-event history.
- Risk and decision information.
- Session information.
- Device activity.
- Monitoring analytics.
- Security alerts.
- Administrative investigation and revocation workflows.

### 3.6 Hospital Workflows

The demonstration application includes separate role-based workspaces.

**Administrator**
- Manage users and devices.
- Review sessions.
- Monitor security events.
- Manage access and organisation settings according to permissions.

**Doctor**
- Work with assigned patient information.
- Record clinical notes and diagnoses.
- Save treatment-related information.

**Nurse**
- View relevant saved patient records.
- Record nursing observations and care-related information.

These are demonstration workflows. They should not be treated as a certified electronic health record or clinical decision-support product.

### 3.7 Organisation Onboarding

The project includes organisation onboarding workflows, including:

- Organisation applications.
- Platform administrator review.
- Organisation approval and suspension controls.
- First administrator invitation.
- User access management.
- Organisation-level role and permission management.

Email-based workflows require valid SMTP configuration.

## 4. How AdaptiveTrust Works

The conceptual access flow is:

1. A user authenticates.
2. The application identifies the user's organisation and account.
3. The device is registered and checked against organisation policy.
4. A server-side session is created.
5. Device proof and other required authentication checks are completed.
6. The user requests a protected resource.
7. AdaptiveTrust validates the session, user and device.
8. The gateway collects available request-context and risk signals.
9. The risk engine evaluates the signals.
10. The configured policy determines whether the request is allowed, monitored or blocked.
11. A security event is recorded for administrative visibility.

### Simplified architecture

```text
              USER
                |
                v
        React Frontend
                |
                v
       FastAPI Application
                |
                v
       Authentication Layer
                |
                v
        Device Verification
                |
                v
        Session Management
                |
                v
       AdaptiveTrust Gateway
                |
                v
       Risk and Policy Engine
                |
          +-----+------+
          |            |
          v            v
       Allow         Block
          |            |
          v            v
    Protected       Security
    Resources        Decision
          |
          v
     Audit Events
          |
          v
    Admin Dashboard
```

## 5. Hospital Demonstration

The hospital environment demonstrates how continuous session security can work in an organisation with sensitive information.

Example:

1. A doctor signs in.
2. The registered device is checked.
3. The doctor accesses a protected patient resource.
4. The gateway evaluates the session and request context.
5. A suspicious context can increase the risk score.
6. The policy determines the access response.
7. An administrator can review the security event and take appropriate action.

The application also demonstrates separate Doctor and Nurse workspaces.

All demonstration patient information should be fictional or otherwise authorised for testing. Do not use real patient information in a public demo.

## 6. Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React |
| Frontend build tool | Vite |
| Backend | Python |
| API framework | FastAPI |
| Database | PostgreSQL |
| Database driver | Psycopg |
| Authentication | Argon2 |
| Device cryptography | Ed25519 |
| MFA | TOTP |
| Risk evaluation | Rule-based scoring with optional anomaly-detection integration |
| Location context | GeoIP / MaxMind database |
| API documentation | OpenAPI / Swagger UI |
| Backend testing | Pytest |
| Type checking | Pyright |
| Frontend validation | ESLint |
| Version control | Git and GitHub |

## 7. Architecture

AdaptiveTrust currently follows a modular-monolith architecture.

The backend is one FastAPI application organised into modules for authentication, devices, sessions, policies, risk evaluation, monitoring, location and other application capabilities.

The frontend is a React application that communicates with the backend through API requests.

PostgreSQL stores organisation, user, device, session, challenge, patient and security-event information.

A modular monolith is appropriate for the current prototype because it keeps development and deployment manageable while maintaining logical separation between responsibilities.

Individual modules can be separated into services later if real deployment requirements justify doing so.

## 8. Project Structure

The following is a high-level structure. It is not an exhaustive list of every source file.

```text
adaptive-trust/
│
├── Backend/
│   ├── main.py
│   ├── database.py
│   ├── auth.py
│   ├── security.py
│   ├── sessions.py
│   ├── devices.py
│   ├── gateway.py
│   ├── gateway_middleware.py
│   ├── risk_engine.py
│   ├── risk_signals.py
│   ├── security_events.py
│   ├── dashboard.py
│   ├── onboarding.py
│   ├── password_reset.py
│   ├── monitoring/
│   ├── location/
│   ├── mfa/
│   ├── ml/
│   └── tests/
│
├── Database/
│   ├── schema.sql
│   └── migrations/
│
├── Frontend/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── services/
│   │   ├── App.jsx
│   │   └── App.css
│   ├── package.json
│   └── vite.config.js
│
├── docs/
├── README.md
└── .gitignore
```

## 9. Database Design

AdaptiveTrust uses PostgreSQL for persistent application and security data.

Important entities include:

| Entity | Purpose |
|---|---|
| Organisations | Organisation identity and configuration |
| Users | User accounts and organisation roles |
| Devices | Registered devices and approval status |
| Sessions | Active and historical user sessions |
| Challenges | One-time cryptographic verification challenges |
| Security events | Risk decisions and security audit information |
| Patients | Hospital demonstration patient information |
| Patient assignments | Patient-to-user access relationships |

Additional tables support MFA, policies, onboarding, location information, monitoring and other application workflows.

The database uses UUID identifiers, relational constraints and organisation-scoped relationships.

## 10. Installation

### Prerequisites

Install:

- Python 3
- Node.js and npm
- PostgreSQL
- Git
- Visual Studio Code or another editor

The commands below use Windows with Git Bash.

### Step 1: Clone the repository

```bash
git clone https://github.com/ksivakumarreddy24-code/adaptive-trust.git

cd adaptive-trust
```

### Step 2: Create a Python virtual environment

```bash
cd Backend

python -m venv venv

source venv/Scripts/activate
```

### Step 3: Install backend dependencies

```bash
python -m pip install --upgrade pip

python -m pip install -r requirements.txt
```

### Step 4: Configure PostgreSQL

Create the required PostgreSQL database.

For development and testing, use separate databases where possible:

```text
adaptivetrust
adaptivetrust_test
```

Do not run test migrations or test scripts against the main development database.

### Step 5: Configure environment variables

Create `Backend/.env` locally using the example in the next section.

Never commit real credentials.

### Step 6: Apply the database schema and migrations

For a fresh test database, apply the baseline schema and migrations in numeric order.

Before using the automated migration script, inspect its migration list and confirm it includes every migration present in `Database/migrations/` on your checked-out branch.

The project migration helper is designed to protect the main development database and target `adaptivetrust_test`.

For an existing database, apply only the migrations that are genuinely pending. Do not blindly rerun every migration against an existing database.

### Step 7: Install frontend dependencies

Open a second terminal:

```bash
cd Frontend

npm ci
```

### Step 8: Start the application

Start the backend and frontend using the commands in [Running the Application](#13-running-the-application).

## 11. Environment Configuration

Create:

```text
Backend/.env
```

Example structure:

```env
DB_HOST=localhost
DB_PORT=5432
DB_NAME=adaptivetrust
DB_USER=your_postgres_username
DB_PASSWORD=your_local_database_password

GEOIP_DATABASE_PATH=your_local_geolite_database_path

SMTP_HOST=
SMTP_PORT=
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=

EMAIL_OTP_SECRET=replace_with_a_random_secret
PLATFORM_ADMIN_BOOTSTRAP_SECRET=replace_with_a_separate_random_secret
FRONTEND_BASE_URL=http://localhost:5173
```

The exact environment variables required depend on the enabled features and configuration in the current backend branch.

Generate random secrets locally. For example:

```bash
openssl rand -hex 32
```

Use different secrets for different purposes.

Do not paste real passwords, SMTP credentials, API keys or private cryptographic keys into GitHub or public documentation.

The GeoIP database is optional. If it is not configured, IP-based location enrichment may be unavailable.

## 12. Database Setup and Migrations

Database schema changes are stored in:

```text
Database/
    schema.sql
    migrations/
```

Migration files are numbered so that changes can be applied in order.

For a fresh installation:

1. Create an empty test database.
2. Apply the baseline schema.
3. Apply migration files in numeric order.
4. Confirm that the required tables and columns exist.
5. Run the backend tests.

For an existing installation:

1. Identify which migrations have already been applied.
2. Inspect the current database schema.
3. Identify pending migrations.
4. Back up the database.
5. Apply only the required migrations.
6. Verify the application and database.

The project does not imply that every migration is safe to execute repeatedly. Review each migration before applying it to an existing database.

## 13. Running the Application

### Backend

From the `Backend` directory:

```bash
source venv/Scripts/activate

DB_NAME=adaptivetrust python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Backend:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

### Frontend

Open a second terminal:

```bash
cd Frontend

npm run dev
```

Open the local address displayed by Vite.

The frontend uses `/api` requests and the Vite development proxy to forward requests to the local FastAPI backend.

For a phone demonstration over a public tunnel, configure the tunnel and backend networking carefully. Do not expose PostgreSQL directly to the internet. A development tunnel is not a production deployment.

## 14. API Documentation

FastAPI generates interactive API documentation.

Open:

```text
http://127.0.0.1:8000/docs
```

The API includes workflows for:

- Authentication and login.
- Device registration and approval.
- Session listing and revocation.
- Device challenge creation and verification.
- MFA setup, enablement and verification.
- Protected hospital resources.
- Gateway risk evaluation.
- Security-event monitoring.
- Security analytics and alerts.
- Organisation onboarding and administration.
- Patient and clinical-record workflows.
- Location and QR-related workflows where configured.

The live OpenAPI documentation is the authoritative reference for the current request schemas, response formats and available endpoints.

## 15. Security and Risk Evaluation

AdaptiveTrust combines deterministic policy checks with available risk signals.

Signals used by the risk engine include:

- New-device context.
- Unusual IP context.
- Unusual location context.
- Unusual access time.
- Failed verification.
- High request frequency.
- Sensitive-resource access.
- Browser or user-agent changes.
- Multiple location observations.

The exact availability of each signal depends on the current collection path and implementation.

The risk engine calculates a score and returns a policy decision.

Typical decision categories include:

| Decision | Meaning |
|---|---|
| Allow | Permit the request |
| Monitor | Permit while recording elevated monitoring information |
| Step-up | Block pending additional verification or policy handling |
| Restrict | Deny access under the configured policy |

The gateway currently permits `allow` and `monitor` decisions and blocks other decisions on protected routes.

A blocked `step_up` decision should not be described as a fully completed automatic verification flow unless the additional verification flow is actually completed.

Risk scores are policy indicators. They are not probabilities that an account has been compromised.

### Machine-learning integration

The backend contains an optional anomaly-detection integration.

Machine-learning output is not a substitute for authentication, session validation or organisation policy.

The model and its contribution require appropriate training, evaluation, monitoring and independent validation before making production security claims.

## 16. Location Intelligence

AdaptiveTrust includes location-related context for security monitoring.

### Available context

IP geolocation can provide approximate city and country information based on the connecting IP address.

Location observations can be associated with organisation, user, device and session records.

### Important limitations

- IP geolocation is approximate.
- It is not GPS.
- It does not prove the user is physically present at a hospital.
- A QR check-in is a token-based zone check-in, not proof of identity or physical presence.
- Indoor positioning needs stronger corroborating signals.

### Roadmap

Potential improvements include:

- QR-based indoor check-in pilots.
- BLE beacon integration.
- GPS integration where appropriate.
- Stronger device-to-location correlation.
- Corroborated location intelligence.

## 17. Testing

Run backend checks from the `Backend` directory with the virtual environment activated.

### Compile Python source

```bash
python -m compileall -q .
```

### Run the backend test suite

```bash
python -m pytest -q
```

### Run static type checking

```bash
pyright .
```

### Run frontend linting

```bash
cd ../Frontend

npm run lint
```

### Build the frontend

```bash
npm run build
```

Record the actual results from the current branch and environment when publishing a release.

A successful test run is useful evidence, but it does not by itself prove production readiness, security certification or resistance to every attack.

## 18. Current Limitations

AdaptiveTrust is a working prototype and MVP foundation. It is not yet a fully independently validated enterprise security product.

Current limitations include:

- Integration is required for applications to use the gateway.
- IP geolocation is approximate rather than verified physical positioning.
- Indoor location needs further validation and stronger signals.
- The optional ML integration needs further real-world evaluation.
- Additional security testing and independent assessment are required.
- Deployment, secrets management, monitoring and operational reliability need production hardening.
- Healthcare workflows are demonstrations, not a certified clinical record system.
- Production-scale performance and multi-tenant isolation require further testing.

## 19. Roadmap

### Current foundation

- Authentication and account security.
- Device registration and approval.
- Cryptographic device challenges.
- Server-side session management.
- Adaptive risk evaluation.
- Protected application routes.
- Organisation-level policies.
- MFA.
- Security-event monitoring.
- Hospital demonstration workflows.
- Approximate IP location context.

### Next

- Complete and validate device-bound identity.
- Stronger WebAuthn and passkey integration.
- Controlled healthcare design-partner pilot.
- QR indoor-location pilot and evaluation.
- Stronger security and performance testing.
- Improved anomaly-detection validation.
- Better operational observability.

### Later

- BLE indoor positioning.
- GPS integration where justified.
- Enterprise SSO integrations.
- SIEM and SOAR integrations.
- Production deployment and scaling.
- Selective service separation when operational needs justify it.

## 20. Security Notice

Do not use this prototype as the sole security control for a production healthcare environment.

Before production deployment, conduct:

- Independent security review.
- Threat modelling.
- Penetration testing.
- Access-control and tenant-isolation testing.
- Secure deployment review.
- Backup and recovery testing.
- Monitoring and incident-response planning.
- Privacy and regulatory review appropriate to the deployment jurisdiction.

Never commit:

- `.env` files.
- Database dumps.
- Private keys.
- Real patient data.
- SMTP credentials.
- Access tokens.
- Local GeoIP database files.
- Generated demo secrets.

If a credential has ever been committed to a public repository, rotate it. Removing the file in a later commit does not remove it from Git history.

## 21. Contributing

Contributions are welcome.

Suggested workflow:

1. Fork the repository.
2. Create a feature branch.
3. Make focused changes.
4. Run backend tests.
5. Run frontend linting and production build.
6. Review the Git diff for secrets and unintended files.
7. Submit a pull request describing the change.

Keep documentation aligned with actual implementation. Clearly label proposed functionality as planned rather than implemented.

## 22. Project Vision

AdaptiveTrust aims to make application access more accountable by continuously evaluating the relationship between identity, device, session, request context and organisational policy.

The hospital demonstration is the first focused use case.

The longer-term opportunity is to provide a reusable security layer for organisations that need better visibility and control over authenticated application sessions.

**AdaptiveTrust — Keep verifying. Keep access accountable.**

---

**Repository:** https://github.com/ksivakumarreddy24-code/adaptive-trust  
**Project:** AdaptiveTrust — Continuous Session Security Platform  
**Status:** Working prototype / MVP foundation

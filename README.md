# BYOX
# AdaptiveTrust – Zero-Trust Security Gateway

**AdaptiveTrust** is a zero-trust security gateway designed to continuously evaluate access to protected application resources using session validation, device trust, security challenges and adaptive risk scoring.

The project demonstrates that a successful login alone should not guarantee continued access. Every protected request must pass through the security gateway, where the session, user, device and risk signals are evaluated.

---

## 1. Problem Statement

Traditional authentication systems generally verify a user's identity during login. However, after successful authentication, a session may remain active even when the device becomes compromised, revoked or suspicious.

This creates security risks such as:

- Unauthorized access through stolen session tokens.
- Access from revoked devices.
- Misuse of active sessions.
- Suspicious access to sensitive resources.
- Lack of continuous session-level security evaluation.

AdaptiveTrust addresses these problems through a zero-trust approach that validates active sessions and evaluates risk before allowing access to protected resources.

## 2. Project Objectives

- Implement a zero-trust security gateway.
- Provide secure user authentication and role-based access control.
- Register, approve and revoke devices.
- Maintain server-side user sessions.
- Support one-time cryptographic security challenges.
- Calculate risk scores using security signals.
- Allow or block protected requests based on risk decisions.
- Provide an administrative dashboard for monitoring devices, sessions and security events.

## 3. Key Features

### Authentication and Authorization
- User login with password verification.
- Role-based access control.
- Organisation-level data isolation.
- Active and inactive user validation.

### Device Management
- Device registration.
- Pending device approval.
- Device revocation.
- Automatic revocation of active sessions belonging to a revoked device.
- Device activity tracking.

### Session Management
- Server-side session storage.
- Secure session token hashing.
- Session expiration.
- Session revocation.
- Session activity tracking.

### Security Challenges
- One-time security challenges.
- Cryptographic signature verification.
- Challenge expiration.
- Replay protection.
- Invalid signature rejection.

### Adaptive Risk Engine
The risk engine evaluates security signals using a weighted rule-based scoring mechanism.

| Security signal | Risk weight |
|---|---:|
| New device | 15 |
| Unusual IP | 8 |
| Unusual location | 15 |
| Unusual time | 5 |
| Failed verification | 12 |
| High request count | 10 |
| Sensitive page access | 10 |
| Different browser | 5 |
| Multiple locations | 20 |

The risk score is capped at 100.

**Risk decisions:**

| Risk score | Decision |
|---|---|
| 0–24 | Allow |
| 25–49 | Monitor |
| 50–74 | Step-up |
| 75–100 | Restrict |

The current risk engine is rule-based. The weights are illustrative and do not represent probabilities.

### Security Gateway
The gateway:
- Validates the session token.
- Checks session status and expiration.
- Checks user and device status.
- Calculates the risk score.
- Records security events.
- Allows or blocks protected requests based on the decision.

Currently, `allow` and `monitor` decisions permit access. `step_up` and `restrict` decisions block access pending further verification or policy handling.

### Admin Dashboard
The React dashboard provides:
- Security summary.
- Recent security events.
- Registered device information.
- Session information.
- Device approval and revocation.
- Session revocation.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Frontend build tool | Vite |
| Backend | Python |
| Backend framework | FastAPI |
| Database | PostgreSQL |
| Database driver | Psycopg |
| Authentication | Password hashing and server-side sessions |
| Cryptography | Ed25519 signature verification |
| API documentation | Swagger UI / OpenAPI |
| Backend testing | Pytest |
| Type checking | Pyright |
| Frontend linting | ESLint |
| Version control | Git and GitHub |

## 5. Project Structure

```text
adaptive-trust/
│
├── Backend/
│   ├── main.py
│   ├── database.py
│   ├── auth.py
│   ├── schemas.py
│   ├── security.py
│   ├── sessions.py
│   ├── devices.py
│   ├── gateway.py
│   ├── gateway_middleware.py
│   ├── risk_engine.py
│   ├── security_events.py
│   ├── dashboard.py
│   ├── demo.py
│   └── tests/
│       └── test_api.py
│
├── Database/
│   ├── schema.sql
│   └── tables.sql
│
├── Frontend/
│   ├── src/
│   │   ├── services/
│   │   │   └── api.js
│   │   └── App.jsx
│   ├── vite.config.js
│   └── package.json
│
├── README.md
├── requirements.txt
└── .gitignore
```

## 6. Database Design

AdaptiveTrust uses PostgreSQL.

The database contains six main tables:

| Table | Purpose |
|---|---|
| organisations | Stores organisation information |
| users | Stores user accounts and roles |
| devices | Stores registered devices and their status |
| sessions | Stores active and historical sessions |
| challenges | Stores one-time security challenges |
| security_events | Stores security decisions and event information |

The schema uses UUID identifiers, foreign keys, constraints and indexes to support organisation-level data separation and relationships.

## 7. Installation and Setup

### Prerequisites

Install the following:

- Python 3
- Node.js and npm
- PostgreSQL
- Git

### Step 1: Clone the repository

```bash
git clone https://github.com/ksivakumarreddy24-code/adaptive-trust.git

cd adaptive-trust
```

### Step 2: Configure PostgreSQL

Create a PostgreSQL database named:

```text
adaptivetrust
```

Open pgAdmin, select the database and execute:

```text
Database/schema.sql
```

Run the schema only when initializing a new, empty database.

### Step 3: Configure backend environment variables

Create a file named `Backend/.env`.

Add your own PostgreSQL connection details:

```env
DB_HOST=localhost
DB_PORT=5432
DB_NAME=adaptivetrust
DB_USER=your_postgres_username
DB_PASSWORD=your_postgres_password
```

Do not upload `.env` or real credentials to GitHub.

### Step 4: Install backend dependencies

From the project root:

```bash
cd Backend

python -m venv venv
```

Activate the environment in Git Bash:

```bash
source venv/Scripts/activate
```

Install dependencies:

```bash
pip install -r ../requirements.txt
```

### Step 5: Start the backend

From the `Backend` directory:

```bash
python -m uvicorn main:app --reload
```

Backend address:

```text
http://127.0.0.1:8000
```

Swagger API documentation:

```text
http://127.0.0.1:8000/docs
```

### Step 6: Install frontend dependencies

Open another terminal:

```bash
cd Frontend

npm install
```

### Step 7: Start the frontend

```bash
npm run dev
```

Open the local address displayed by Vite in your browser.

The frontend uses the Vite development proxy to forward `/api` requests to the backend.

## 8. API Endpoints

The main application endpoints are:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Home |
| GET | `/health` | Backend health |
| GET | `/db-health` | Database health |
| POST | `/auth/login` | User login |
| POST | `/devices/register` | Register a device |
| GET | `/organisations/{organisation_id}/devices` | List devices |
| POST | `/organisations/{organisation_id}/devices/{device_id}/approve` | Approve device |
| POST | `/organisations/{organisation_id}/devices/{device_id}/revoke` | Revoke device |
| GET | `/sessions/me` | View own sessions |
| POST | `/sessions/{session_id}/revoke` | Revoke a session |
| POST | `/sessions/{session_id}/challenge` | Create a security challenge |
| POST | `/sessions/{session_id}/verify` | Verify a security challenge |
| POST | `/gateway/evaluate` | Evaluate access risk |
| GET | `/dashboard/{organisation_id}/summary` | Dashboard summary |
| GET | `/dashboard/{organisation_id}/events` | Security events |
| POST | `/demo/{scenario}` | Run a demo scenario |
| GET | `/protected/hospital-records` | Example protected resource |

Swagger UI provides the request schemas and response details for each endpoint.

## 9. Risk Evaluation Demo

AdaptiveTrust includes three predefined demonstration scenarios:

**Normal**
- Simulates normal access.
- Expected decision: `allow`.

**Suspicious**
- Simulates suspicious access signals.
- Expected decision: `step_up`.

**High Risk**
- Simulates multiple high-risk signals.
- Expected decision: `restrict`.

These scenarios demonstrate how the risk engine changes access decisions based on security signals.

## 10. Testing and Verification

The backend API tests use Pytest.

Run the tests from the `Backend` directory:

```bash
python -m pytest tests/test_api.py -v
```

The current test suite contains 51 passing test cases.

Run the cryptographic security test:

```bash
python test_security.py
```

Run static type checking:

```bash
pyright .
```

Run frontend linting:

```bash
cd ../Frontend
npm run lint
```

Build the frontend:

```bash
npm run build
```

Previously verified results:

- Backend API tests: 51 passed.
- Cryptographic security test: passed.
- Pyright: 0 errors, 0 warnings, 0 informations.
- ESLint: passed.
- Vite production build: passed.

## 11. Future Enhancements

Possible future improvements include:

- Automatic IP-change detection.
- Reliable location and network anomaly detection.
- Request-frequency monitoring.
- Session idle timeout enforcement.
- Actual step-up verification enforcement on protected resources.
- Stronger device enrollment and device-bound authentication.
- Android integration using Android Keystore.
- WebAuthn/passkey integration.
- Machine-learning-based risk analysis.
- Production deployment and monitoring.

## 12. Current Project Scope and Limitations

AdaptiveTrust is an academic MVP and security prototype, not a production-ready security product.

The risk engine currently uses predefined weights and rules. Some signals are available for demo evaluation but are not yet automatically collected from real-world request telemetry.

The step-up decision currently blocks the request rather than automatically completing an additional verification flow.

Device enrollment, cryptographic key storage and deployment security require further hardening before production use.

## 13. Project Outcome

AdaptiveTrust demonstrates a zero-trust approach to application access by combining authentication, device trust, server-side session management, cryptographic challenges, adaptive risk scoring and a security gateway.

The project provides a foundation for continuous access evaluation instead of relying only on initial login authentication.

---

**Repository:** https://github.com/ksivakumarreddy24-code/adaptive-trust

**Project:** AdaptiveTrust – Zero-Trust Security Gateway
## Organisation onboarding and demo setup

See [ONBOARDING_SETUP.md](ONBOARDING_SETUP.md) for the Platform Super Admin bootstrap, organisation application and first-admin invitation flow, SMTP/OTP configuration, migration `014`, Windows/Git Bash setup commands, and the five-minute investor demo sequence.


## Consolidated security and administration update

Apply database migration `Database/migrations/016_password_reset_and_public_rate_limits.sql` after migrations 001–015. The update adds single-use email password reset for organisation users and Platform Super Admins, revokes active sessions after a successful reset, adds first-time Platform Admin setup in `/platform-admin`, and exposes organisation role and branding management in the administrator dashboard. Public Platform Admin login and organisation application requests use the existing hashed rate-limit buckets.

Configure these environment values before using password reset email:

- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`
- `SMTP_USE_SSL=true` only when the SMTP provider requires implicit TLS; otherwise STARTTLS is used.
- `PASSWORD_RESET_BASE_URL=https://your-domain.example/reset-password` (use the actual public frontend URL).
- Keep `PLATFORM_ADMIN_BOOTSTRAP_SECRET` at least 32 characters and provide it only during first-time setup.

Password reset returns a generic response whether or not an account exists. Reset tokens are stored as hashes, expire after 20 minutes, are single-use, and trigger session revocation. SMTP delivery must be tested with your own provider credentials before production use.

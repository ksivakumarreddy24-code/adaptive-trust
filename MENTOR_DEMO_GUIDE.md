# AdaptiveTrust — Mentor / Investor Demo Guide

Use `ONBOARDING_SETUP.md` for database migration, environment setup, Platform Super Admin bootstrap, Windows/Git Bash run commands, and the detailed five-minute demo script.

## Existing security gateway features retained

- Multi-tenant hospital dashboard with overview, devices and sessions.
- Security intelligence: events, analytics and alerts.
- Global location map and organisation building/floor/zone management.
- Temporary QR location check-in flow.
- Organisation security policies, MFA login, device approval and session controls.
- Ed25519 browser identity and session device challenge verification.
- Role-based access control with organisation-scoped permissions.
- Rule-based risk scoring and security-event recording.

## New onboarding screens

- `/apply-organisation`: organisation application form.
- `/platform-admin`: separate Platform Super Admin login, review/approval/rejection, and organisation suspend/reactivate controls.
- `/accept-invitation`: one-use first-admin invitation acceptance and first-browser activation.

## Important safety notes

- Run automated tests only against `adaptivetrust_test`; existing integration tests enforce this.
- Do not enable mandatory MFA for all users until each active user has enrolled. The existing policy logic prevents a lockout when the policy is changed through the policy API.
- Keep `.env`, demo private keys, database dumps and local backups out of source control and shared archives. The original uploaded archive contained local environment and demo secret files; the packaged update excludes them. Rotate any device keys that were exposed in prior shared copies.
- IP geolocation is approximate. QR check-in is the current indoor-location method. BLE and advanced biometric claims are not part of this verified demo.

## Current validation boundary

Python compilation and the focused non-database test set passed (53 tests). ESLint passed. Full PostgreSQL integration tests, live migration application, SMTP delivery and the Vite production build remain to be run in the user's Windows/PostgreSQL environment; details and exact commands are in `ONBOARDING_SETUP.md`.

# AdaptiveTrust implementation batch 1

This patch adds:
- Migration 006 for organisation buildings, floors, zones, one-time QR tokens and location observations.
- IP geolocation observation history alongside the existing latest-session location cache.
- Admin APIs to manage the location hierarchy, issue short-lived QR tokens and inspect location history.
- Authenticated one-time QR check-in. Tokens are random, stored only as SHA-256 hashes, expire after 1-15 minutes and can be redeemed once.
- Organisation-scoped hospital patient/record queries. Admins see their organisation's patients; doctors and nurses see assigned patients; nurses see nursing observations, care instructions and treatment records.
- Doctor/nurse frontend workspace and API wrappers, while preserving the existing admin dashboard.

## Apply safely
1. Back up `adaptivetrust_test`.
2. Apply migration 006 to `adaptivetrust_test` only.
3. Copy the patch files into matching paths in your local repository.
4. Start backend and frontend; check `/health` and `/docs`.
5. Test the APIs and existing test suite against the test database.
6. Only after successful review, back up and migrate the main database.

Do not run `Database/schema.sql` against an existing database; it is for a new empty database.

## New APIs
- `POST /locations/{organisation_id}/buildings` (admin)
- `POST /locations/{organisation_id}/floors` (admin)
- `POST /locations/{organisation_id}/zones` (admin)
- `GET /locations/{organisation_id}/hierarchy` (admin)
- `POST /locations/{organisation_id}/qr-tokens` (admin; returns one-time token)
- `POST /locations/check-in` (authenticated user)
- `GET /locations/{organisation_id}/history` (admin)
- `GET /protected/hospital-records` (admin, doctor or nurse; protected by AdaptiveTrust middleware)

## Location semantics
`ip_geolocation` is approximate IP-based location, not GPS. `qr_check_in` means the authenticated account scanned a valid one-time code; it is not proof of physical presence. GPS and BLE are reserved source types and are not implemented by this patch.

## Validation status
- Python bytecode compilation passed for backend source.
- Full pytest collection could not run in this isolated review container because project dependencies (including `psycopg`) are not installed.
- Frontend production build could not run because installing npm dependencies timed out in this isolated review container.
- Migration 006 has not been applied to any database. Apply it to `adaptivetrust_test` first.

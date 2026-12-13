# AdaptiveTrust — Device Proof Enforcement Patch (Phase 1)

This patch integrates the existing Ed25519 browser identity with login and authenticated API access.

## What this patch changes

1. Adds `sessions.device_verified_at` through migration `011_enforce_session_device_proof.sql`.
2. Persists that timestamp only after a valid, unexpired, single-use Ed25519 challenge is verified against the device's registered public key.
3. Requires device proof in `get_current_user()` for authenticated API routes. Only the two session challenge endpoints bypass this requirement so a newly created session can complete proof.
4. Requires device proof in the `/protected/` gateway middleware.
5. Updates the frontend password and MFA login flows to sign the session challenge with the already-enrolled, non-extractable IndexedDB private key before saving the authenticated dashboard state.
6. Updates API tests to prove the device during normal test login and adds negative coverage for unverified sessions.
7. Adds the column to both fresh-database schema files.

## Important behaviour

- Existing sessions have `device_verified_at = NULL` after the migration. They are intentionally not trusted. Sign out and sign in again so the browser completes device proof.
- The login browser must have the matching private key in IndexedDB and the matching device ID. The frontend will not silently generate a new key during login.
- If the browser key is missing, lost, or does not match the entered device ID, use the existing browser-enrollment process, wait for administrator approval, and then sign in using that new device ID.
- This phase proves possession at session establishment. It does not yet implement periodic re-proof or request-by-request signatures. The session remains bounded by its existing expiry and revocation controls.
- The patch does not implement WebAuthn/passkeys, VPN reputation, risk-signal corrections, role-matrix changes, theme work, or the remaining API trust-boundary fixes. Those are separate phases.

## Apply safely

1. Stop the backend and frontend development servers.
2. Back up both PostgreSQL databases before applying the migration.
3. Copy the files in this archive into the matching paths in your repository, allowing the changed source files to replace their existing versions. Do not replace your `.env` files or any demo secret files.
4. Apply migration 011 to BOTH databases, `adaptivetrust` and `adaptivetrust_test`.
5. Restart the backend and frontend.
6. In the browser, use the device ID corresponding to the browser identity previously enrolled in IndexedDB. Complete login; the frontend will automatically request and sign the session challenge.
7. Verify the dashboard loads, then test that a direct session without proof is denied by the API tests.

### Git Bash migration commands

Replace `YOUR_DB_USER` with the PostgreSQL username configured in `Backend/.env`. Do not paste your password into chat.

```bash
"/c/Program Files/PostgreSQL/18/bin/psql.exe" -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust -v ON_ERROR_STOP=1 -f Database/migrations/011_enforce_session_device_proof.sql

"/c/Program Files/PostgreSQL/18/bin/psql.exe" -h localhost -p 5432 -U YOUR_DB_USER -d adaptivetrust_test -v ON_ERROR_STOP=1 -f Database/migrations/011_enforce_session_device_proof.sql
```

Check that the migration exists in each database:

```sql
SELECT column_name, data_type
FROM information_schema.columns
WHERE table_name = 'sessions'
  AND column_name = 'device_verified_at';
```

### Verification commands

Run from the repository root:

```bash
cd Backend
python -m compileall -q .
python -m pytest -q
cd ../Frontend
npm run lint
npm run build
```

The integration tests intentionally use `adaptivetrust_test`; keep the test database name and existing safety guard unchanged.

## Exposed demo private keys — required security cleanup

The uploaded source archive included plaintext private keys in:

- `Backend/demo_secrets/hospital_demo.json`
- `Backend/demo_secrets/hospital_demo_test.json`

Do not copy these files into the patch. Treat any corresponding active device keys as exposed. Revoke the affected devices, register fresh device keys, and approve the replacement devices. Add the patterns in `SECURITY_GITIGNORE_ADDITIONS.txt` to the repository's existing `.gitignore`. If these files were committed, removing them in a later commit does not erase their Git history; rotate the keys regardless.

## Expected result

- A session token alone is not enough to use authenticated API routes.
- The session must first complete a fresh, single-use device challenge.
- An invalid signature, missing browser key, wrong device ID, expired challenge, replayed challenge, inactive device or revoked session must not establish device proof.

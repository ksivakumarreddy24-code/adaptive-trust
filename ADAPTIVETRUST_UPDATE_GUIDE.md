# AdaptiveTrust consolidated update

This is a **patch**, not a replacement project. Copy the included folders/files into your existing AdaptiveTrust project and allow the included files to replace the matching paths. Keep your current `.env`, `.env.development.local`, database data, `.git` folder, and other local files unchanged.

## Apply in this order

1. Back up your current project and database.
2. Copy the patch contents into the project root, preserving the folder structure.
3. Apply `Database/migrations/016_password_reset_and_public_rate_limits.sql` after migrations 001–015.
4. Add the new variables from `Backend/.env.example` to your existing `Backend/.env`. Do not overwrite your current environment file. Set real SMTP values, a long random `RATE_LIMIT_SECRET`, a long random `PLATFORM_ADMIN_BOOTSTRAP_SECRET`, and the public `PASSWORD_RESET_BASE_URL`.
5. Restart the backend.
6. In `Frontend`, run `npm ci`, then `npm run lint` and `npm run build` on your Windows development machine.
7. Restart the frontend and open `/platform-admin`. If no Platform Super Admin exists, complete the one-time setup form with the bootstrap secret. Otherwise, sign in normally.
8. Test password reset using an account and SMTP mailbox you control. Confirm that the email arrives, the link works once, and the old sessions are revoked.

## Included changes

- One-time password reset for tenant users and Platform Super Admins; token hashes only, 20-minute expiry, single use, generic request response, and session revocation.
- First-time Platform Super Admin setup UI using the existing protected bootstrap endpoint.
- Role creation and permission editing UI using the existing RBAC endpoints.
- Organisation profile and branding settings UI using the existing organisation endpoints.
- IP and account-aware rate limits for Platform Admin login, organisation applications, and password-reset requests.
- Updated setup documentation and focused password-reset validation tests.

## Important deployment notes

- SMTP delivery cannot be confirmed until you configure and test your own SMTP provider.
- Set `PASSWORD_RESET_BASE_URL` to the public frontend URL ending in `/reset-password`.
- Do not commit real secrets or environment files.
- No Back buttons were added to the Apply Organisation, Platform Admin, or invitation screens.

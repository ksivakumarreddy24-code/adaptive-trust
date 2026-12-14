# AdaptiveTrust login and password-reset UI fix

This is a small corrective patch for the consolidated update.

## Files to replace

Copy these files into the existing project, preserving folder paths:

- `Frontend/src/OnboardingPortal.jsx`
- `Frontend/src/OnboardingPortal.css`
- `Frontend/src/main.jsx`

Do not replace the whole project and do not overwrite your `.env` file or database.

## Fixes

- `/reset-password` now opens the password-reset screen instead of the normal dashboard.
- Platform Admin setup waits for `/platform/status` before choosing setup or sign-in, preventing the setup form from flashing for a moment.
- Password fields have Show/Hide controls.
- After requesting a reset email, the page confirms the request and offers Return to Sign In.
- After a successful password change, the page asks the user to sign in again and offers Return to Sign In.
- Existing theme and portal styling are retained.

## Email delivery checks

The backend password-reset endpoint intentionally returns a generic response whether or not an account exists. This prevents account enumeration. A message on screen does not prove that an email was delivered.

Check the backend terminal for `Password reset email could not be sent`. Confirm these values in your existing `Backend/.env`:

- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USERNAME`
- `SMTP_PASSWORD`
- `SMTP_FROM_EMAIL`
- `SMTP_USE_SSL`
- `PASSWORD_RESET_BASE_URL`

For local development, `PASSWORD_RESET_BASE_URL=http://localhost:5173/reset-password` is suitable when you open the app through localhost. For a deployed app, set it to the real frontend URL ending in `/reset-password`.

Also confirm migration `016_password_reset_and_public_rate_limits.sql` has been applied. Platform reset requests only send mail when the supplied email belongs to an active row in `platform_admins`; organisation-admin accounts are in the tenant users table and are a different account type.

## Verify on Windows

From the `Frontend` folder:

```bash
npm run lint
npm run build
```

Then restart the frontend and backend. Test `/platform-admin`, choose Forgot password, request the link, open the email link, set a new password, and return to sign in.

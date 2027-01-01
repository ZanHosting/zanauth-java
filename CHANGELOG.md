# Changelog

All notable changes to this package are documented here. Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month.

## 2027.1.0

- The library itself is unchanged since 2026.12.2.
- The web sign-in example passes the user's IP address when it finishes the sign-in and at every refresh, as ZanAuth's IP address check needs.
- The README says that adding a secret or a key to a machine takes the Credentials manager role.
- The sign-up fields and an app's profile fields take only -1 (off), 1 (optional) or 100 (required), as their descriptions say.

## 2026.12.2

- The sign-in options take `inviteKey`, the `za_invite_key` of an invite link, so that an invited user can sign up.
- The customer area takes back a role invite to a team: `team.deleteRoleInvite`, for a galaxy and for a solar system.
- `signIn.finish`, `session.refresh`, `tokens.introspect` and `request.authenticate` take an optional client IP. Send it when the IP address check is on or a static key is limited to address ranges; without it, refreshing a session or checking such a key fails from another address.
- The cached discovery document and signing keys are used for at most 24 hours after the last successful read. An app that hasn't been able to read ZanAuth's keys for 24 hours refuses tokens until it can.
- Printing a `SignInStart` leaves out `state`, `nonce` and the login hint.
- The web sign-in example signs out only on a POST from its own page.

## 2026.12.1

- A token whose header has `crit` is refused, as RFC 7515 requires.
- The web sign-in example keeps the session when a refresh fails for a passing reason, and ends it only when ZanAuth answers `invalid_grant`.

## 2026.12.0

Initial release.

- OAuth 2.0 sign-in that always uses PKCE for web apps, public apps, and programs via `signIn.start`, `signIn.finish`, and ZanAuth-initiated sign-in (`initiate_login_uri`).
- Verifies access tokens and ID tokens locally and supports token introspection.
- Stores sessions in sealed cookies using the shared format understood by every ZanAuth SDK, with key rotation support.
- Requests machine tokens with a client secret or private key, and provides the customer-area management API under `client.api`.
- Provides program account management under `client.account`.
- Supports EdDSA, ES256, ES384, and RS256 on Java 17 and later, plus ML-DSA on Java 24 and later.
- Public app sessions now retain the latest ID token so the sign-out URL can send `id_token_hint` automatically, letting mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies still omit the ID token so cookie sizes do not grow.

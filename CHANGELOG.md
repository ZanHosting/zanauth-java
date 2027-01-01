# Changelog

All notable changes to this package are documented here. Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month.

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

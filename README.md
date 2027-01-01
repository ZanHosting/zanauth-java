# ZanAuth SDK for Java

This library is the official Java SDK for [ZanAuth](https://zanauth.com). It helps Java 17 and newer applications sign users in, protect APIs, obtain machine tokens, and call the ZanAuth management API. It relies only on the JDK and brings in no third-party dependencies.

Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that handles the parts that are easy to get wrong (such as PKCE, `state`, `nonce`, the `iss` callback check, local token verification, and sealed session cookies) so you don't have to build them yourself.

This is version 2027.1.0.

- **Sign-in:** Always uses OAuth 2.0 with PKCE, `state`, and `nonce`, and validates the `iss` parameter returned on the callback.
- **Tokens:** Verifies access tokens and ID tokens locally, supports token introspection, and requests machine tokens with a client secret or private key.
- **Sessions:** Stores sessions in sealed cookies using the shared format understood by every ZanAuth SDK, with key rotation support.
- **ZanAuth's API:** Provides the customer-area management API under `client.api` and program account management under `client.account`.

Start with [QUICKSTART.md](QUICKSTART.md) to get a working sign-in running in a few minutes. The [examples](examples/) directory covers web sign-in, protecting an API, machine tokens, the management API, a public app, and program accounts. For release notes, see [CHANGELOG.md](CHANGELOG.md).

## Install

Build it from source and install it into your local Maven repository using JDK 17 or later and Maven 3.9 or later:

```sh
git clone https://github.com/zanhosting/zanauth-java.git
cd zanauth-java
mvn install
```

Then add it as a dependency in your project:

```xml
<dependency>
  <groupId>com.zanhosting</groupId>
  <artifactId>zanauth</artifactId>
  <version>2027.1.0</version>
</dependency>
```

```kotlin
repositories { mavenLocal() }                  // Gradle
dependencies { implementation("com.zanhosting:zanauth:2027.1.0") }
```

If you aren't using Maven, run `./build.sh` to compile `build/zanauth.jar` and add that JAR to your classpath.

## Before you start

Create a server application in ZanAuth (which comes with a client secret) and register the two URLs used by the examples:

- Your **redirect URI**: `http://localhost:8765/callback`, where users return after signing in.
- Your **sign-out redirect URI**: `http://localhost:8765/`, where users return after signing out.

ZanAuth requires an exact match for both URLs, including the trailing slash. See [QUICKSTART.md](QUICKSTART.md) for a step-by-step walkthrough. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-java`.

The public-app example needs a second app, a public one without a secret, with `http://localhost:8765/callback` as its redirect URI. Its client ID goes in `ZANAUTH_PUBLIC_CLIENT_ID`.

## The client

```java
Client client = Client.builder(issuer, clientId)
    .clientSecret(secret)          // or .privateKey(new PrivateKey(key, "EdDSA", kid)); neither for a public app
    .build();
```

Create a single client instance and share it across threads. Because `issuer` is matched exactly against each token's `iss` claim, write it exactly as ZanAuth shows it, without a trailing slash.

| Part | Calls |
|---|---|
| `signIn` | `start(redirectUri, options)`, `finish(callbackUrl, pending)` |
| `session` | `seal`, `open`, `openPending`, `refresh`, `SessionClient.generateSessionKey()` |
| `signOut` | `url(session, returnTo)` |
| `tokens` | `verifyAccessToken(token, audience)`, `verifyIdToken(token, nonce)`, `introspect(staticKey)` returns `active`, `subject`, `clientId`, `scope`, `expiresAt` and `raw` |
| `request` | `authenticate(headerByName, audience, sessionKeys)` returns `SignedIn` or `SignedOut` |
| `machine` | `token(scopes, resource)` |
| `api` | Customer-area API, such as `client.api.galaxies.solarSystems.planets.list(galaxyId, solarSystemId)` |
| `account` | `url()` |

`new SignInOptions()` has `scopes(...)` (`openid profile email` by default), `prompt`, `loginHint`, `uiLocales`, `resource`, `inviteKey` (sent as `za_invite_key`) and `extraParameter(name, value)` (another authorization parameter). An extra parameter with a name the SDK sets itself is refused with `invalid_config`.

`request.authenticate` takes a lookup function that maps a header name to its value, such as `exchange.getRequestHeaders()::getFirst` or a servlet's `request::getHeader`.

Discovery metadata and signing keys are cached for up to 10 minutes. If ZanAuth is temporarily unreachable, the SDK keeps using the cached copy for up to 24 hours after it last read it. After that it refuses tokens until it can read ZanAuth's keys again. The default cache lives in memory. If you implement `Cache` to store cached data elsewhere, make sure only your application can write to that store, because anyone who can modify cached keys controls which keys your app trusts.

Anything marked as internal may change at any time.

## ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```java
Map<String, Client> clients = Map.of(firstIssuer, first, secondIssuer, second);
SignInStart start = SignInClient.startFromInitiateLogin(
    request.getParameter("iss"), request.getParameter("login_hint"), clients::get, redirectUri,
    new SignInOptions().inviteKey(request.getParameter("za_invite_key")));
// Seal start.pending() and redirect to start.url(), just like after client.signIn.start.
```

The fifth `SignInOptions` argument is optional; the SDK copies it and leaves your instance unchanged. If no client matches the issuer, the method throws a `CallbackException` with `code()` set to `unknown_issuer` without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

## Errors

Rejected calls throw a `ZanAuthException` with `code()` (consistent across every ZanAuth SDK), along with `status()`, `requestId()`, and `oauthError()` when ZanAuth returned a response. `request.authenticate` returns `SignedOut` instead of throwing.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `problem()`, under `errors`:

```java
try {
    client.api.galaxies.update(galaxyId, Map.of("display_name", ""));
} catch (HttpException error) {
    if (error.status() != 422) {
        throw error;
    }
    System.out.println(((Map<?, ?>) error.problem()).get("errors"));
}
```

## Signature algorithms

This SDK supports EdDSA, ES256, ES384, and RS256. ML-DSA requires Java 24 or later; earlier releases reject ML-DSA tokens with `unsupported_algorithm`.

## Sessions

`session.seal` returns the cookies to set along with any leftover cookie names to delete, and `session.open(cookies, keys)` decrypts the cookies back into session data. `keys` is a list of 32-byte keys, each made with `SessionClient.generateSessionKey()`. A session has `accessToken()`, `accessTokenExpiresAt()`, `refreshToken()`, `subject()`, `issuer()` and `expiresAt()` (when the session ends); a pending sign-in has its own `expiresAt()`. Times are Unix seconds. To make a session from your own store, set the fields by name: `Session.builder().accessToken(…).accessTokenExpiresAt(…).expiresAt(…).build()`. Values larger than 3,800 bytes (for example, in an organization using ML-DSA) are split across `za_session` and `za_session.1`. If a session still exceeds two cookies, sealing fails with `invalid_config`, and you should store the session in your own backend instead.

The sealed cookie format is shared across every ZanAuth SDK. Stored sessions keep the tokens along with the user's subject and issuer rather than the raw ID token; `finish` and `refresh` return the ID token's claims on `session.claims()`.

`session.open` refuses a session cookie whose time has passed with `code()` `token_expired`. `session.openPending` and `signIn.finish` refuse a pending sign-in whose time has passed with `pending_expired`; start the sign-in again.

## The client IP

When your organization or app has the IP address check on, or a static key is limited to address ranges, ZanAuth needs the visitor's address, not your server's. Give it to `signIn.finish`, `session.refresh`, `tokens.introspect` and `request.authenticate` as `clientIp`, the last argument of an overload. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set. Pass it when you finish the sign-in and at every refresh: an app that passes it only at the refresh can still sign out a user who has both IPv4 and IPv6. ZanAuth uses it only when your app has a client secret. Without the check, leave it out. A value that is not an IP address is refused with `invalid_config`. The examples pass the address their server sees.

## Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `signOut.url(session, returnTo)` passes it as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `session.seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

## Android and Kotlin

The JAR is compiled for Java 17 and uses only standard JDK classes, falling back to `HttpURLConnection` where `java.net.http` isn't available. However, it has **not been tested on Android or from Kotlin**. Don't embed a client secret in an Android app; treat it as a public app instead.

## Running tests

Run the build and offline test suite with:

```sh
./build.sh    # builds build/zanauth.jar targeting Java 17
./test.sh     # builds and runs the full suite against a local mock issuer; requires JDK 24+ and openssl
```

## License and security

This SDK is licensed under the Apache License 2.0; see [LICENSE](LICENSE) for the full text. To report a security vulnerability, follow the instructions in [SECURITY.md](SECURITY.md). To submit changes, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Protecting APIs and machine-to-machine tokens

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

To see an API accept a machine's token, start `examples/ProtectApi.java` and run the machine token example with `EXAMPLE_API_URL=http://localhost:8766/`; it sends the token there and prints the answer.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: an unencrypted PKCS#8 PEM private key (the example signs with EdDSA). This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
openssl genpkey -algorithm ed25519 -out machine-key.pem && openssl pkey -in machine-key.pem -pubout
```

## Management API (`client.api`)

The `client.api` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become field names, and path IDs become method arguments. For searchable collections, `list` iterates through all pages automatically.

Requests go to `https://zanauth.com` by default, and you can override that URL with `apiUrl`. Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass `apiToken` using **a static key from your own ZanAuth account**, not an app's client secret.

```java
Client client = Client.builder("https://auth.zanauth.com", "manage")
    .apiToken(() -> System.getenv("ZANAUTH_KEY"))
    .build();
for (Object app : client.api.galaxies.solarSystems.planets.list(galaxyId, solarSystemId)) {
    System.out.println(((Map<?, ?>) app).get("display_name"));
}
```

To run the example, create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `./build.sh && java -cp build/zanauth.jar examples/ManageApi.java` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

## Account API (`client.account`)

With `client.account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```java
String accountToken = client.machine.token(List.of(), client.account.url()).token();
```

| Call | Description |
|---|---|
| `get(token)` | Read the program's account details. |
| `credentials.create(token, body)` | Create a new credential. |
| `credentials.list(token, body)` | Search credentials, one kind at a time. |
| `credentials.delete(token, id)` | Revoke a credential. |
| `roleInvites.accept(token, id)` | Accept a pending role invite. |
| `roleInvites.decline(token, id)` | Decline a pending role invite. |
| `deleteSatellite(token, id)` | Revoke an authorized app and end all of its active sessions. |
| `endSignIn(token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.account.userinfo(accessToken)` returns the claims for the user associated with an app's access token. See `examples/Account.java` for a full example.

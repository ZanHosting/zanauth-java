# Sign in with ZanAuth from Java

To follow this guide, you'll need Java 17 or later and a ZanAuth organization (you can create one at [zanauth.com](https://zanauth.com)).

## 1. Set up ZanAuth

Create a server application in ZanAuth (which comes with a client secret). Register `http://localhost:8765/callback` as its redirect URI and `http://localhost:8765/` as its sign-out redirect URI. Copy the app's client ID, client secret, and audience from the app's page.

## 2. Run the example

Clone this repository, set the environment variables, build the JAR, and run the web example:

```sh
export ZANAUTH_ISSUER=https://your-organization.zanauth.com   # your organization's issuer URL, no trailing slash
export ZANAUTH_CLIENT_ID=…  ZANAUTH_CLIENT_SECRET=…
export ZANAUTH_AUDIENCE=…          # the app's audience
export ZANAUTH_SESSION_KEY=$(openssl rand -base64 32)
./build.sh
java -cp build/zanauth.jar examples/WebSignIn.java
```

Open http://localhost:8765/ in your browser and sign in. Once signed in, the page displays your signed-in identity.

On your first visit, choose **Create an account**, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8765 is already in use, update the port in `WebSignIn.java` and update the redirect URI registered for your app in ZanAuth.

## 3. Add ZanAuth to your own app

Add the dependency to your project (see [README.md](README.md)), then integrate the sign-in flow:

```java
import com.zanauth.*;

Client client = Client.builder(issuer, clientId).clientSecret(clientSecret).build();

// 1. Redirect the user to ZanAuth.
SignInStart start = client.signIn.start(redirectUri);
client.session.seal(start.pending(), keys).cookies().forEach(this::setCookie);
redirect(start.url());

// 2. Handle the callback.
PendingSignIn pending = client.session.openPending(cookies, keys);
Session session = client.signIn.finish(callbackUrl, pending);
SealedCookies sealed = client.session.seal(session, keys);
sealed.cookies().forEach(this::setCookie);
sealed.clear().forEach(this::deleteCookie);
String userId = session.claims().subject();

// 3. On later requests, see who is signed in.
Session signedIn = client.session.open(cookies, keys); // throws once the session has ended
String signedInUser = signedIn.subject();
```

`keys` is a `List<byte[]>` of 32-byte session keys stored alongside your app's other secrets (the example generates one with `openssl rand -base64 32`). Create a single `Client` instance and share it across threads. See [README.md](README.md) for the rest of the API.

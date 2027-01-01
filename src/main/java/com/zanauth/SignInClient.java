package com.zanauth;

import com.zanauth.internal.Base64Url;
import com.zanauth.internal.ClientAuth;
import com.zanauth.internal.Discovery;
import com.zanauth.internal.Grant;
import com.zanauth.internal.Http;
import com.zanauth.internal.Random;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;

/** Authorization Code flow with PKCE S256, state, nonce, and RFC 9207 {@code iss} validation. */
public final class SignInClient {
    // A sign-in at ZanAuth can take up to two hours, so the pending sign-in has to outlast that.
    private static final long PENDING_LIFETIME_SECONDS = 7500;
    // What the SDK itself puts on the authorize address; extraParameter may name none of them.
    private static final List<String> OWN_PARAMETERS = List.of(
        "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource");

    private final String issuer;
    private final ClientAuth auth;
    private final Discovery discovery;
    private final Grant grant;
    private final TokensClient tokens;
    private final LongSupplier clock;

    SignInClient(String issuer, ClientAuth auth, Discovery discovery, Grant grant, TokensClient tokens, LongSupplier clock) {
        this.issuer = issuer;
        this.auth = auth;
        this.discovery = discovery;
        this.grant = grant;
        this.tokens = tokens;
        this.clock = clock;
    }

    public SignInStart start(String redirectUri) {
        return start(redirectUri, new SignInOptions());
    }

    public SignInStart start(String redirectUri, SignInOptions options) {
        for (String name : OWN_PARAMETERS) {
            if (options.extraParameters.containsKey(name)) {
                throw new ConfigException("invalid_config", "extraParameter may not name '" + name + "': the SDK sets it itself.");
            }
        }
        String endpoint = discovery.endpoint("authorization_endpoint");
        PendingSignIn pending = PendingSignIn.builder()
            .state(Base64Url.encode(Random.bytes(32)))
            .nonce(Base64Url.encode(Random.bytes(32)))
            .codeVerifier(Base64Url.encode(Random.bytes(48)))
            .redirectUri(redirectUri)
            .expiresAt(clock.getAsLong() + PENDING_LIFETIME_SECONDS)
            .build();
        Map<String, String> params = new LinkedHashMap<>(options.extraParameters);
        params.put("response_type", "code");
        params.put("client_id", auth.clientId());
        params.put("redirect_uri", redirectUri);
        params.put("scope", String.join(" ", options.scopes));
        params.put("state", pending.state());
        params.put("nonce", pending.nonce());
        params.put("code_challenge", challenge(pending.codeVerifier()));
        params.put("code_challenge_method", "S256");
        if (options.prompt != null) {
            params.put("prompt", options.prompt);
        }
        if (options.loginHint != null) {
            params.put("login_hint", options.loginHint);
        }
        if (options.uiLocales != null) {
            params.put("ui_locales", options.uiLocales);
        }
        if (options.resource != null) {
            params.put("resource", options.resource);
        }
        if (options.inviteKey != null && !options.inviteKey.isEmpty()) {
            params.put("za_invite_key", options.inviteKey);
        }
        return new SignInStart(endpoint + (endpoint.contains("?") ? "&" : "?") + Http.form(params), pending);
    }

    /**
     * Starts a sign-in triggered by a request to the app's {@code initiate_login_uri}
     * (OpenID Connect Core section 4). {@code iss} and {@code loginHint} come from the
     * request; {@code clientFor} returns the {@link Client} for an issuer (or null).
     * The client's issuer must match {@code iss} exactly (ignoring one trailing slash),
     * or this method throws without making any requests.
     *
     * @throws CallbackException {@code unknown_issuer}
     */
    public static SignInStart startFromInitiateLogin(
        String iss, String loginHint, Function<String, Client> clientFor, String redirectUri) {
        return startFromInitiateLogin(iss, loginHint, clientFor, redirectUri, new SignInOptions());
    }

    public static SignInStart startFromInitiateLogin(
        String iss, String loginHint, Function<String, Client> clientFor, String redirectUri, SignInOptions options) {
        if (iss != null && !iss.isEmpty()) {
            boolean slashed = iss.endsWith("/");
            String bare = slashed ? iss.substring(0, iss.length() - 1) : iss;
            for (String candidate : new String[] {iss, slashed ? bare : iss + "/"}) {
                Client client = clientFor.apply(candidate);
                if (client == null || !client.signIn.issuer.equals(bare)) {
                    continue;
                }
                return client.signIn.start(redirectUri,
                    loginHint == null || loginHint.isEmpty() ? options : options.copy().loginHint(loginHint));
            }
        }
        throw new CallbackException("unknown_issuer", "No sign-in client is configured for this issuer.");
    }

    /** {@code callbackUrl} must be the full URL ZanAuth redirected the user back to. */
    public Session finish(String callbackUrl, PendingSignIn pending) {
        return finish(callbackUrl, pending, null);
    }

    /**
     * The same, telling ZanAuth the visitor's address. Send it when the IP address check is on. A null
     * {@code clientIp} sends none.
     */
    public Session finish(String callbackUrl, PendingSignIn pending, String clientIp) {
        Map<String, String> form = new LinkedHashMap<>(TokensClient.clientIpField(clientIp));
        if (clock.getAsLong() >= pending.expiresAt()) {
            throw new CallbackException("pending_expired", "The sign-in took too long. Start it again.");
        }
        Map<String, String> query = query(callbackUrl);
        if (!MessageDigest.isEqual(
            pending.state().getBytes(StandardCharsets.UTF_8),
            query.getOrDefault("state", "").getBytes(StandardCharsets.UTF_8))) {
            throw new CallbackException("invalid_state", "Callback 'state' does not match the pending sign-in.");
        }
        String iss = query.get("iss");
        boolean required = Boolean.TRUE.equals(discovery.document().get("authorization_response_iss_parameter_supported"));
        if (iss == null ? required : !iss.equals(issuer)) {
            throw new CallbackException("invalid_issuer", "Callback 'iss' does not match the configured issuer.");
        }
        String error = query.get("error");
        if (error != null) {
            String description = query.getOrDefault("error_description", "Authorization failed with '" + error + "'.");
            throw new CallbackException("invalid_callback", error + ": " + description, null, null, error, null);
        }
        String code = query.getOrDefault("code", "");
        if (code.isEmpty()) {
            throw new CallbackException("invalid_callback", "Callback URL is missing 'code'.");
        }
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", pending.redirectUri());
        form.put("code_verifier", pending.codeVerifier());
        Map<String, Object> data = grant.request(form);
        Claims claims = null;
        if (data.get("id_token") instanceof String idToken && !idToken.isEmpty()) {
            claims = tokens.verifyIdToken(idToken, pending.nonce());
        } else if (data.get("scope") instanceof String scope && List.of(scope.split(" ")).contains("openid")) {
            throw new TokenException("invalid_token", "The token answer is missing id_token.");
        }
        return SessionClient.fromAnswer(data, clock.getAsLong(), claims, null, !auth.confidential());
    }

    private static String challenge(String verifier) {
        try {
            return Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Returns the first value for each query parameter name. */
    private static Map<String, String> query(String url) {
        String bare = url.split("#", 2)[0];
        Map<String, String> found = new LinkedHashMap<>();
        int at = bare.indexOf('?');
        if (at < 0) {
            return found;
        }
        try {
            for (String pair : bare.substring(at + 1).split("&")) {
                String[] parts = pair.split("=", 2);
                found.putIfAbsent(
                    URLDecoder.decode(parts[0], "UTF-8"),
                    parts.length == 2 ? URLDecoder.decode(parts[1], "UTF-8") : "");
            }
        } catch (IllegalArgumentException | UnsupportedEncodingException error) {
            throw new CallbackException("invalid_callback", "The callback URL could not be read.");
        }
        return found;
    }
}

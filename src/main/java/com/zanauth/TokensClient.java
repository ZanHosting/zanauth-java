package com.zanauth;

import com.zanauth.internal.Base64Url;
import com.zanauth.internal.ClientAuth;
import com.zanauth.internal.Discovery;
import com.zanauth.internal.Http;
import com.zanauth.internal.Json;
import com.zanauth.internal.Verify;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Local verification for {@code at+jwt} access tokens and ID tokens, plus introspection for static API keys. */
public final class TokensClient {
    private static final long CLOCK_LEEWAY_SECONDS = 30;
    private static final List<String> ACCESS_TYPES = List.of("at+jwt", "application/at+jwt");

    private static final Pattern IPV4 =
        Pattern.compile("((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)");
    private static final Pattern IPV6_CHARACTERS = Pattern.compile("[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*");

    private final String issuer;
    private final ClientAuth auth;
    private final Discovery discovery;
    private final Http http;
    private final LongSupplier clock;

    TokensClient(String issuer, ClientAuth auth, Discovery discovery, Http http, LongSupplier clock) {
        this.issuer = issuer;
        this.auth = auth;
        this.discovery = discovery;
        this.http = http;
        this.clock = clock;
    }

    /** Verifies an RFC 9068 {@code at+jwt} access token locally once discovery and JWKS are cached. */
    public Claims verifyAccessToken(String token, String audience) {
        if (audience == null || audience.isEmpty()) {
            throw new ConfigException("invalid_config", "The expected audience is empty.");
        }
        return Claims.of(verify(token, audience, ACCESS_TYPES));
    }

    /** Verifies an OpenID Connect ID token from a sign-in. */
    public Claims verifyIdToken(String token, String nonce) {
        if (nonce == null || nonce.isEmpty()) {
            throw new ConfigException("invalid_config", "The expected nonce is empty.");
        }
        Claims claims = verifyRefreshedIdToken(token);
        if (!(claims.raw().get("nonce") instanceof String got
            && MessageDigest.isEqual(nonce.getBytes(StandardCharsets.UTF_8), got.getBytes(StandardCharsets.UTF_8)))) {
            throw new TokenException("invalid_nonce", "The ID token's nonce does not match.");
        }
        return claims;
    }

    /** Verifies a refreshed ID token, which is not required to include a nonce (OpenID Connect Core §12.2). */
    Claims verifyRefreshedIdToken(String token) {
        String clientId = auth.clientId();
        Map<String, Object> payload = verify(token, clientId, null);
        if (payload.get("aud") instanceof List<?> audience && audience.size() > 1 && !clientId.equals(payload.get("azp"))) {
            throw new TokenException("invalid_audience", "An ID token for several audiences must name this client as 'azp'.");
        }
        return Claims.of(payload);
    }

    /** Introspects a static API key with ZanAuth (RFC 7662). Makes a network request. */
    public Introspection introspect(String staticKey) {
        return introspect(staticKey, null);
    }

    /**
     * Introspects a static API key, telling ZanAuth the address it was presented from, for a key
     * limited to address ranges. A null {@code clientIp} sends none.
     */
    public Introspection introspect(String staticKey, String clientIp) {
        Map<String, String> from = clientIpField(clientIp);
        if (!auth.confidential()) {
            throw new ConfigException("missing_credential", "Introspection needs the app's credential.");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", staticKey);
        form.putAll(from);
        // A client assertion always targets the token endpoint, even when calling introspection.
        Map<String, String> headers = auth.apply(discovery.endpoint("token_endpoint"), form);
        Map<String, Object> data = http.json(discovery.endpoint("introspection_endpoint"), "POST", headers, form);
        return new Introspection(
            Boolean.TRUE.equals(data.get("active")),
            data.get("sub") instanceof String sub ? sub : null,
            data.get("client_id") instanceof String id ? id : null,
            data.get("scope") instanceof String scope ? scope : null,
            data.get("exp") instanceof Long exp ? exp : null,
            data);
    }

    /** The form field that carries the visitor's address to ZanAuth, or nothing without one. */
    static Map<String, String> clientIpField(String clientIp) {
        if (clientIp == null) {
            return Map.of();
        }
        if (!isIpAddress(clientIp)) {
            throw new ConfigException("invalid_config", "The client IP is not an IP address.");
        }
        return Map.of("za_client_ip", clientIp);
    }

    /** Reads the text only: nothing is looked up. */
    private static boolean isIpAddress(String text) {
        if (IPV4.matcher(text).matches()) {
            return true;
        }
        if (!IPV6_CHARACTERS.matcher(text).matches()) {
            return false;
        }
        try {
            return new URI("http://[" + text + "]").getHost() != null;
        } catch (URISyntaxException notAnAddress) {
            return false;
        }
    }

    static boolean audienceMatches(Object claim, String expected) {
        return expected.equals(claim) || claim instanceof List<?> list && list.contains(expected);
    }

    private static Map<String, Object> object(String part) {
        byte[] json = Base64Url.decode(part);
        return json == null ? null : Json.object(new String(json, StandardCharsets.UTF_8));
    }

    /** {@code types} is null when verifying an ID token. */
    private Map<String, Object> verify(String token, String audience, List<String> types) {
        String[] parts = token == null ? new String[0] : token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new TokenException("token_malformed", "A JWT has three dot-separated parts.");
        }
        Map<String, Object> header = object(parts[0]);
        Map<String, Object> payload = object(parts[1]);
        byte[] signature = Base64Url.decode(parts[2]);
        if (header == null || payload == null || signature == null) {
            throw new TokenException("token_malformed", "The JWT could not be decoded.");
        }
        if (!(header.get("alg") instanceof String alg && !alg.isEmpty())) {
            throw new TokenException("token_malformed", "The JWT header is missing 'alg'.");
        }
        if (alg.toLowerCase(Locale.ROOT).equals("none")
            || !(discovery.document().get("id_token_signing_alg_values_supported") instanceof List<?> listed
                && listed.contains(alg))) {
            throw new TokenException("algorithm_not_allowed", "The issuer does not sign with this algorithm.");
        }
        if (header.containsKey("crit")) {
            throw new TokenException("invalid_token", "JWT header has critical extensions (crit), and this SDK supports none.");
        }
        Object typ = header.get("typ");
        if (types == null) {
            // Reject access tokens offered where an ID token is expected.
            if (typ != null && !(typ instanceof String text && text.equalsIgnoreCase("JWT"))) {
                throw new TokenException("invalid_token_type", "This is not an ID token.");
            }
        } else if (!(typ instanceof String text && types.contains(text.toLowerCase(Locale.ROOT)))) {
            throw new TokenException("invalid_token_type", "This is not an access token.");
        }
        // Validate claims before checking the signature so clearly invalid tokens do not trigger a JWKS fetch.
        if (!issuer.equals(payload.get("iss"))) {
            throw new TokenException("invalid_issuer", "The token's issuer is not the configured issuer.");
        }
        if (!audienceMatches(payload.get("aud"), audience)) {
            throw new TokenException("invalid_audience", "The token is not meant for this audience.");
        }
        long now = clock.getAsLong();
        if (!(payload.get("exp") instanceof Long exp)) {
            throw new TokenException("invalid_token", "The token has no 'exp'.");
        }
        if (now >= exp) {
            throw new TokenException("token_expired", "The token has expired.");
        }
        if (!(payload.get("iat") instanceof Long iat)) {
            throw new TokenException("invalid_token", "The token has no 'iat'.");
        }
        Object nbf = payload.get("nbf");
        if (nbf != null && !(nbf instanceof Long)) {
            throw new TokenException("invalid_token", "The token's 'nbf' is not a number.");
        }
        if (iat > now + CLOCK_LEEWAY_SECONDS || nbf instanceof Long from && from > now + CLOCK_LEEWAY_SECONDS) {
            throw new TokenException("token_not_yet_valid", "The token is not valid yet.");
        }
        if (!(payload.get("sub") instanceof String sub && !sub.isEmpty())) {
            throw new TokenException("invalid_token", "The token has no 'sub'.");
        }
        if (!(header.get("kid") instanceof String kid && !kid.isEmpty())) {
            throw new TokenException("token_malformed", "The JWT header is missing 'kid'.");
        }
        Map<String, Object> jwk = discovery.key(kid);
        if (jwk.get("alg") != null && !alg.equals(jwk.get("alg")) || jwk.get("use") != null && !"sig".equals(jwk.get("use"))) {
            throw new TokenException("invalid_key", "The signing key does not fit the token's algorithm.");
        }
        if (!Verify.signature(alg, jwk, parts[0] + "." + parts[1], signature)) {
            throw new TokenException("invalid_signature", "The signature is not valid.");
        }
        return payload;
    }
}

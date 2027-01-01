package com.zanauth;

import com.zanauth.internal.ClientAuth;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Authenticates an incoming HTTP request and returns who is signed in. Headers
 * are passed as a lookup function so any server framework works:
 * {@code request::getHeader} for a servlet, or
 * {@code exchange.getRequestHeaders()::getFirst} for the JDK HTTP server.
 */
public final class RequestClient {
    private final TokensClient tokens;
    private final SessionClient session;
    private final ClientAuth auth;

    RequestClient(TokensClient tokens, SessionClient session, ClientAuth auth) {
        this.tokens = tokens;
        this.session = session;
        this.auth = auth;
    }

    public AuthResult authenticate(Function<String, String> header, String audience) {
        return authenticate(header, audience, null, SessionClient.SESSION_COOKIE);
    }

    public AuthResult authenticate(Function<String, String> header, String audience, List<byte[]> sessionKeys) {
        return authenticate(header, audience, sessionKeys, SessionClient.SESSION_COOKIE);
    }

    /**
     * Checks the Bearer token first, or falls back to the session cookie when
     * {@code sessionKeys} are configured. JWTs are verified locally; any other
     * Bearer value is treated as a static API key and introspected with ZanAuth
     * when this client has a credential.
     */
    public AuthResult authenticate(Function<String, String> header, String audience, List<byte[]> sessionKeys, String cookieName) {
        return authenticate(header, audience, sessionKeys, cookieName, null);
    }

    /**
     * The same, telling ZanAuth the visitor's address, for a static key limited to address ranges.
     * {@code sessionKeys} and {@code clientIp} may be null.
     */
    public AuthResult authenticate(
        Function<String, String> header, String audience, List<byte[]> sessionKeys, String cookieName, String clientIp) {
        if (audience == null || audience.isEmpty()) {
            return new SignedOut("invalid_config", "The expected audience is empty.", null);
        }
        try {
            TokensClient.clientIpField(clientIp);
            String authorization = header.apply("Authorization");
            if (authorization != null && !authorization.isEmpty()) {
                String[] parts = authorization.trim().split(" ", 2);
                String token = parts.length == 2 ? parts[1].trim() : "";
                if (!parts[0].equalsIgnoreCase("bearer") || token.isEmpty()) {
                    return new SignedOut("invalid_token", "The Authorization header holds no Bearer token.", null);
                }
                if (token.split("\\.", -1).length == 3 || !auth.confidential()) {
                    return new SignedIn(tokens.verifyAccessToken(token, audience), token);
                }
                Introspection found = tokens.introspect(token, clientIp);
                if (!found.active()) {
                    return new SignedOut("invalid_token", "The key is not active.", null);
                }
                if (!TokensClient.audienceMatches(found.raw().get("aud"), audience)) {
                    return new SignedOut("invalid_audience", "The key is not meant for this audience.", null);
                }
                return new SignedIn(Claims.of(found.raw()), token);
            }
            if (sessionKeys != null) {
                Map<String, String> cookies = cookies(header.apply("Cookie"));
                if (!cookies.getOrDefault(cookieName, "").isEmpty()) {
                    Session opened = session.open(cookies, sessionKeys, cookieName);
                    return new SignedIn(tokens.verifyAccessToken(opened.accessToken(), audience), opened.accessToken());
                }
            }
        } catch (ZanAuthException error) {
            return new SignedOut(error.code(), error.getMessage(), error.requestId());
        }
        return new SignedOut("missing_credential", "The request carries no credential.", null);
    }

    /** Parses a {@code Cookie} header, keeping the first value for any repeated name. */
    public static Map<String, String> cookies(String header) {
        Map<String, String> found = new LinkedHashMap<>();
        if (header != null) {
            for (String pair : header.split(";")) {
                String[] parts = pair.trim().split("=", 2);
                found.putIfAbsent(parts[0], parts.length == 2 ? parts[1] : "");
            }
        }
        return found;
    }
}

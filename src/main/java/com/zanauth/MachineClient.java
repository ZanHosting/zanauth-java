package com.zanauth;

import com.zanauth.internal.ClientAuth;
import com.zanauth.internal.Grant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.LongSupplier;

/** Obtains and caches machine-to-machine {@code client_credentials} tokens until shortly before expiry. */
public final class MachineClient {
    private static final long REFRESH_BUFFER_SECONDS = 30;

    private final String issuer;
    private final ClientAuth auth;
    private final Grant grant;
    private final Cache cache;
    private final LongSupplier clock;

    MachineClient(String issuer, ClientAuth auth, Grant grant, Cache cache, LongSupplier clock) {
        this.issuer = issuer;
        this.auth = auth;
        this.grant = grant;
        this.cache = cache;
        this.clock = clock;
    }

    /**
     * Requests (or returns from cache) a token for {@code resource} (RFC 8707: the API's
     * audience URN or resource URL), which may be null.
     */
    public synchronized AccessToken token(List<String> scopes, String resource) {
        if (!auth.confidential()) {
            throw new ConfigException("missing_credential", "A machine token needs a client secret or a private key.");
        }
        TreeSet<String> wanted = new TreeSet<>(scopes);
        wanted.remove("");
        String scope = String.join(" ", wanted);
        String key = String.join("\n", "machine", issuer, auth.clientId(), scope, resource == null ? "" : resource);
        Map<String, Object> kept = cache.get(key);
        if (kept != null && ((Number) kept.get("expires_at")).longValue() - REFRESH_BUFFER_SECONDS > clock.getAsLong()) {
            return new AccessToken((String) kept.get("token"), ((Number) kept.get("expires_at")).longValue(),
                (String) kept.get("token_type"), (String) kept.get("scope"));
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        if (!scope.isEmpty()) {
            form.put("scope", scope);
        }
        if (resource != null && !resource.isEmpty()) {
            form.put("resource", resource);
        }
        Map<String, Object> data = grant.request(form);
        AccessToken token = new AccessToken(
            (String) data.get("access_token"),
            clock.getAsLong() + (Long) data.get("expires_in"),
            data.get("token_type") instanceof String type ? type : "Bearer",
            data.get("scope") instanceof String given ? given : null);
        Map<String, Object> entry = new HashMap<>();
        entry.put("token", token.token());
        entry.put("expires_at", token.expiresAt());
        entry.put("token_type", token.tokenType());
        entry.put("scope", token.scope());
        cache.set(key, entry);
        return token;
    }
}

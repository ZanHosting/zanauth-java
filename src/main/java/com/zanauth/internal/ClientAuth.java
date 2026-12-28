package com.zanauth.internal;

import com.zanauth.PrivateKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;

/** Authenticates the client at the token and introspection endpoints. */
public final class ClientAuth {
    private static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private final String clientId;
    private final String secret;
    private final PrivateKey key;
    private final Function<byte[], byte[]> sign;
    private final LongSupplier clock;

    /** {@code sign} signs with {@code key}; both are null without a private key. */
    public ClientAuth(String clientId, String secret, PrivateKey key, Function<byte[], byte[]> sign, LongSupplier clock) {
        this.clientId = clientId;
        this.secret = secret;
        this.key = key;
        this.sign = sign;
        this.clock = clock;
    }

    public String clientId() {
        return clientId;
    }

    public boolean confidential() {
        return key != null || secret != null && !secret.isEmpty();
    }

    /** Populates the form parameters and returns the headers to send with the request. */
    public Map<String, String> apply(String tokenEndpoint, Map<String, String> form) {
        if (key != null) {
            long now = clock.getAsLong();
            Map<String, Object> header = new LinkedHashMap<>();
            header.put("alg", key.alg());
            header.put("typ", "JWT");
            if (key.kid() != null) {
                header.put("kid", key.kid());
            }
            Map<String, Object> claims = new LinkedHashMap<>();
            claims.put("iss", clientId);
            claims.put("sub", clientId);
            claims.put("aud", tokenEndpoint);
            claims.put("jti", Base64Url.encode(Random.bytes(24)));
            claims.put("iat", now);
            claims.put("exp", now + 60);
            String input = part(header) + "." + part(claims);
            form.put("client_id", clientId);
            form.put("client_assertion_type", ASSERTION_TYPE);
            form.put("client_assertion", input + "." + Base64Url.encode(sign.apply(input.getBytes(StandardCharsets.US_ASCII))));
            return Map.of();
        }
        if (confidential()) {
            String pair = Http.encode(clientId) + ":" + Http.encode(secret);
            return Map.of("Authorization", "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8)));
        }
        form.put("client_id", clientId);
        return Map.of();
    }

    private static String part(Map<String, Object> object) {
        return Base64Url.encode(Json.write(object).getBytes(StandardCharsets.UTF_8));
    }
}

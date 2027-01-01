package com.zanauth.internal;

import com.zanauth.Cache;
import com.zanauth.HttpException;
import com.zanauth.TokenException;
import com.zanauth.ZanAuthException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Caches discovery metadata and JWKS keys for at most 10 minutes so keys
 * removed from ZanAuth stop being accepted promptly. A failed fetch keeps
 * serving the cached copy until 24 hours after its last good read, and retries
 * after a one-minute cooldown. An unknown {@code kid} triggers an early JWKS
 * refetch, also rate-limited to once per minute. Only one thread fetches at a
 * time; concurrent callers use the cached copy and block only when no usable
 * value is cached.
 */
public final class Discovery {
    private static final long MAX_AGE_SECONDS = 600;
    private static final long RETRY_SECONDS = 60;
    /** A copy this long after its last good read counts as missing. */
    private static final long KEPT_SECONDS = 86400;

    private final String issuer;
    private final Http http;
    private final Cache cache;
    private final LongSupplier clock;
    private final Map<String, ReentrantLock> locks = new ConcurrentHashMap<>();

    public Discovery(String issuer, Http http, Cache cache, LongSupplier clock) {
        this.issuer = issuer;
        this.http = http;
        this.cache = cache;
        this.clock = clock;
    }

    public Map<String, Object> document() {
        return cached("discovery", this::readDocument, false);
    }

    public String endpoint(String name) {
        if (document().get(name) instanceof String value) {
            return value;
        }
        throw new TokenException("discovery_failed", "The discovery document is missing " + name + ".");
    }

    public Map<String, Object> key(String kid) {
        for (boolean early : new boolean[] {false, true}) {
            for (Object entry : (List<?>) cached("jwks", this::readKeys, early).get("keys")) {
                Map<String, Object> key = Json.asObject(entry);
                if (key != null && kid.equals(key.get("kid"))) {
                    return key;
                }
            }
        }
        throw new TokenException("unknown_key_id", "No signing key has this kid.");
    }

    private Map<String, Object> cached(String name, Supplier<Map<String, Object>> read, boolean early) {
        String key = name + "\n" + issuer;
        Map<String, Object> entry = cache.get(key);
        Map<String, Object> value = entry == null ? null : Json.asObject(entry.get("value"));
        if (!early && value != null && fresh(entry)) {
            return value;
        }
        ReentrantLock lock = locks.computeIfAbsent(key, ignored -> new ReentrantLock());
        if (value == null || !usable(entry) || early) {
            lock.lock();
        } else if (!lock.tryLock()) {
            return value;
        }
        try {
            Map<String, Object> current = cache.get(key);
            entry = current == null ? new HashMap<>() : new HashMap<>(current);
            long now = clock.getAsLong();
            boolean wanted = early || entry.get("value") == null || !fresh(entry);
            long triedAt = entry.get("tried_at") instanceof Number number ? number.longValue() : 0;
            if (wanted && now - triedAt >= RETRY_SECONDS) {
                entry.put("tried_at", now);
                // Record the attempt before fetching so a slow or failing issuer is only queried once.
                cache.set(key, new HashMap<>(entry));
                try {
                    Map<String, Object> fetched = read.get();
                    entry = new HashMap<>(Map.of("value", fetched, "read_at", now, "tried_at", now));
                } catch (ZanAuthException error) {
                    Map<String, Object> failure = new HashMap<>();
                    failure.put("http", error instanceof HttpException);
                    failure.put("code", error.code());
                    failure.put("message", error.getMessage());
                    failure.put("status", error.status());
                    failure.put("request_id", error.requestId());
                    entry.put("error", failure);
                }
                cache.set(key, entry);
            }
            Map<String, Object> answer = Json.asObject(entry.get("value"));
            if (answer != null && usable(entry)) {
                return answer;
            }
            throw failure(Json.asObject(entry.get("error")));
        } finally {
            lock.unlock();
        }
    }

    private static ZanAuthException failure(Map<String, Object> kept) {
        if (kept == null) {
            return new HttpException("network_error", "Could not reach ZanAuth.");
        }
        String code = (String) kept.get("code");
        String message = (String) kept.get("message");
        Integer status = kept.get("status") instanceof Number number ? number.intValue() : null;
        String requestId = (String) kept.get("request_id");
        return Boolean.TRUE.equals(kept.get("http"))
            ? new HttpException(code, message, status, requestId, null, null)
            : new TokenException(code, message, status, requestId, null, null);
    }

    private boolean usable(Map<String, Object> entry) {
        long readAt = entry.get("read_at") instanceof Number number ? number.longValue() : 0;
        return clock.getAsLong() - readAt < KEPT_SECONDS;
    }

    private boolean fresh(Map<String, Object> entry) {
        long readAt = entry.get("read_at") instanceof Number number ? number.longValue() : 0;
        long age = clock.getAsLong() - readAt;
        return age >= 0 && age < MAX_AGE_SECONDS;
    }

    private Map<String, Object> readDocument() {
        Map<String, Object> document = http.json(issuer + "/.well-known/openid-configuration", "GET", Map.of(), null);
        if (!issuer.equals(document.get("issuer"))) {
            throw new TokenException("discovery_failed", "The discovery document names another issuer.");
        }
        // Allow plain HTTP only when the configured issuer itself uses local HTTP.
        boolean local = issuer.startsWith("http://");
        document.forEach((name, value) -> {
            if ((name.endsWith("_endpoint") || name.equals("jwks_uri"))
                && !(value instanceof String url && Http.secure(url, local))) {
                throw new TokenException("discovery_failed", "The discovery document's " + name + " is not an https address.");
            }
        });
        return document;
    }

    private Map<String, Object> readKeys() {
        if (!(http.json(endpoint("jwks_uri"), "GET", Map.of(), null).get("keys") instanceof List<?> keys)) {
            throw new TokenException("jwks_failed", "The JWKS has no list of keys.");
        }
        return Map.of("keys", new ArrayList<Object>(keys));
    }
}

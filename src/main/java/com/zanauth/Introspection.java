package com.zanauth;

import java.util.Map;
import java.util.Objects;

/**
 * RFC 7662 introspection response for a static API key. {@code raw} is the whole answer;
 * {@code expiresAt} is Unix seconds. A field the answer does not have is null.
 */
public final class Introspection {
    private final boolean active;
    private final String subject;
    private final String clientId;
    private final String scope;
    private final Long expiresAt;
    private final Map<String, Object> raw;

    Introspection(boolean active, String subject, String clientId, String scope, Long expiresAt, Map<String, Object> raw) {
        this.active = active;
        this.subject = subject;
        this.clientId = clientId;
        this.scope = scope;
        this.expiresAt = expiresAt;
        this.raw = raw;
    }

    public boolean active() {
        return active;
    }

    public String subject() {
        return subject;
    }

    public String clientId() {
        return clientId;
    }

    public String scope() {
        return scope;
    }

    public Long expiresAt() {
        return expiresAt;
    }

    public Map<String, Object> raw() {
        return raw;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Introspection that
            && active == that.active
            && Objects.equals(subject, that.subject)
            && Objects.equals(clientId, that.clientId)
            && Objects.equals(scope, that.scope)
            && Objects.equals(expiresAt, that.expiresAt)
            && Objects.equals(raw, that.raw);
    }

    @Override
    public int hashCode() {
        return Objects.hash(active, subject, clientId, scope, expiresAt, raw);
    }

    @Override
    public String toString() {
        return "Introspection[active=" + active + ", subject=" + subject + ", clientId=" + clientId + ", scope=" + scope + ", expiresAt=" + expiresAt + ", raw=" + raw + "]";
    }
}

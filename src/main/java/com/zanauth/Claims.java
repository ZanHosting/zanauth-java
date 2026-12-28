package com.zanauth;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Claims from a verified token. {@code audience} is a String, a list, or null;
 * {@code raw} contains every claim, with whole numbers stored as Long.
 */
public final class Claims {
    private final String subject;
    private final String issuer;
    private final Object audience;
    private final long issuedAt;
    private final long expiresAt;
    private final Long notBefore;
    private final String scope;
    private final String clientId;
    private final String tokenId;
    private final Map<String, Object> raw;

    Claims(String subject, String issuer, Object audience, long issuedAt, long expiresAt, Long notBefore, String scope, String clientId, String tokenId, Map<String, Object> raw) {
        this.subject = subject;
        this.issuer = issuer;
        this.audience = audience;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.notBefore = notBefore;
        this.scope = scope;
        this.clientId = clientId;
        this.tokenId = tokenId;
        this.raw = raw;
    }

    public String subject() {
        return subject;
    }

    public String issuer() {
        return issuer;
    }

    public Object audience() {
        return audience;
    }

    public long issuedAt() {
        return issuedAt;
    }

    public long expiresAt() {
        return expiresAt;
    }

    public Long notBefore() {
        return notBefore;
    }

    public String scope() {
        return scope;
    }

    public String clientId() {
        return clientId;
    }

    public String tokenId() {
        return tokenId;
    }

    public Map<String, Object> raw() {
        return raw;
    }

    static Claims of(Map<String, Object> payload) {
        Object audience = payload.get("aud");
        return new Claims(
            payload.get("sub") instanceof String sub ? sub : "",
            payload.get("iss") instanceof String iss ? iss : "",
            audience instanceof String || audience instanceof List<?> ? audience : null,
            payload.get("iat") instanceof Long iat ? iat : 0,
            payload.get("exp") instanceof Long exp ? exp : 0,
            payload.get("nbf") instanceof Long nbf ? nbf : null,
            payload.get("scope") instanceof String text ? text : null,
            payload.get("client_id") instanceof String text ? text : null,
            payload.get("jti") instanceof String text ? text : null,
            payload);
    }

    public boolean hasScope(String name) {
        return scope != null && List.of(scope.split(" ")).contains(name);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Claims that
            && Objects.equals(subject, that.subject)
            && Objects.equals(issuer, that.issuer)
            && Objects.equals(audience, that.audience)
            && issuedAt == that.issuedAt
            && expiresAt == that.expiresAt
            && Objects.equals(notBefore, that.notBefore)
            && Objects.equals(scope, that.scope)
            && Objects.equals(clientId, that.clientId)
            && Objects.equals(tokenId, that.tokenId)
            && Objects.equals(raw, that.raw);
    }

    @Override
    public int hashCode() {
        return Objects.hash(subject, issuer, audience, issuedAt, expiresAt, notBefore, scope, clientId, tokenId, raw);
    }

    @Override
    public String toString() {
        return "Claims[subject=" + subject + ", issuer=" + issuer + ", audience=" + audience + ", issuedAt=" + issuedAt + ", expiresAt=" + expiresAt + ", notBefore=" + notBefore + ", scope=" + scope + ", clientId=" + clientId + ", tokenId=" + tokenId + ", raw=" + raw + "]";
    }
}

package com.zanauth;

import java.util.Objects;

/** A machine-to-machine access token. */
public final class AccessToken {
    private final String token;
    private final long expiresAt;
    private final String tokenType;
    private final String scope;

    AccessToken(String token, long expiresAt, String tokenType, String scope) {
        this.token = token;
        this.expiresAt = expiresAt;
        this.tokenType = tokenType;
        this.scope = scope;
    }

    public String token() {
        return token;
    }

    public long expiresAt() {
        return expiresAt;
    }

    public String tokenType() {
        return tokenType;
    }

    public String scope() {
        return scope;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AccessToken that
            && Objects.equals(token, that.token)
            && expiresAt == that.expiresAt
            && Objects.equals(tokenType, that.tokenType)
            && Objects.equals(scope, that.scope);
    }

    @Override
    public int hashCode() {
        return Objects.hash(token, expiresAt, tokenType, scope);
    }

    @Override
    public String toString() {
        return "AccessToken[expiresAt=" + expiresAt + ", tokenType=" + tokenType + ", scope=" + scope + "]";
    }
}

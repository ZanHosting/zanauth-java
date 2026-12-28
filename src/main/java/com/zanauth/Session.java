package com.zanauth;

import java.util.Objects;

/**
 * A signed-in user's tokens as plain data, suitable for storing in your own
 * session store. Times are Unix seconds; {@code expiresAt} is ZanAuth's
 * {@code za_session_exp}. {@code subject} and {@code issuer} come from the
 * verified ID token and are checked on refresh. {@code claims} holds the claims
 * verified by {@code finish} or {@code refresh} (or null) and is not stored
 * in the cookie. {@code idToken} is the latest ID token, retained only for public
 * apps (clients with no client credential) so sign-out can pass {@code id_token_hint}
 * and skip the confirmation prompt. Omitted from sealed session cookies.
 */
public final class Session {
    private final String accessToken;
    private final long accessTokenExpiresAt;
    private final String refreshToken;
    private final String subject;
    private final String issuer;
    private final long expiresAt;
    private final Claims claims;
    private final String idToken;

    private Session(Builder set) {
        this.accessToken = set.accessToken;
        this.accessTokenExpiresAt = set.accessTokenExpiresAt;
        this.refreshToken = set.refreshToken;
        this.subject = set.subject;
        this.issuer = set.issuer;
        this.expiresAt = set.expiresAt;
        this.claims = set.claims;
        this.idToken = set.idToken;
    }

    /** Makes a Session, for example from your own session store. */
    public static Builder builder() {
        return new Builder();
    }

    public String accessToken() {
        return accessToken;
    }

    public long accessTokenExpiresAt() {
        return accessTokenExpiresAt;
    }

    public String refreshToken() {
        return refreshToken;
    }

    public String subject() {
        return subject;
    }

    public String issuer() {
        return issuer;
    }

    public long expiresAt() {
        return expiresAt;
    }

    public Claims claims() {
        return claims;
    }

    public String idToken() {
        return idToken;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Session that
            && Objects.equals(accessToken, that.accessToken)
            && accessTokenExpiresAt == that.accessTokenExpiresAt
            && Objects.equals(refreshToken, that.refreshToken)
            && Objects.equals(subject, that.subject)
            && Objects.equals(issuer, that.issuer)
            && expiresAt == that.expiresAt
            && Objects.equals(claims, that.claims)
            && Objects.equals(idToken, that.idToken);
    }

    @Override
    public int hashCode() {
        return Objects.hash(accessToken, accessTokenExpiresAt, refreshToken, subject, issuer, expiresAt, claims, idToken);
    }

    @Override
    public String toString() {
        return "Session[accessTokenExpiresAt=" + accessTokenExpiresAt + ", expiresAt=" + expiresAt + "]";
    }

    /** Sets the fields of a Session by name; a field not set is null, or 0 for a time. */
    public static final class Builder {
        private String accessToken;
        private long accessTokenExpiresAt;
        private String refreshToken;
        private String subject;
        private String issuer;
        private long expiresAt;
        private Claims claims;
        private String idToken;

        private Builder() {}

        public Builder accessToken(String value) {
            accessToken = value;
            return this;
        }

        public Builder accessTokenExpiresAt(long value) {
            accessTokenExpiresAt = value;
            return this;
        }

        public Builder refreshToken(String value) {
            refreshToken = value;
            return this;
        }

        public Builder subject(String value) {
            subject = value;
            return this;
        }

        public Builder issuer(String value) {
            issuer = value;
            return this;
        }

        public Builder expiresAt(long value) {
            expiresAt = value;
            return this;
        }

        public Builder claims(Claims value) {
            claims = value;
            return this;
        }

        public Builder idToken(String value) {
            idToken = value;
            return this;
        }

        public Session build() {
            return new Session(this);
        }
    }
}

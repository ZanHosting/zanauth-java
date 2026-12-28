package com.zanauth;

import java.util.Objects;

/** Temporary state passed from {@code signIn.start} to {@code signIn.finish}. Store it in a sealed cookie. */
public final class PendingSignIn {
    private final String state;
    private final String nonce;
    private final String codeVerifier;
    private final String redirectUri;
    private final long expiresAt;

    private PendingSignIn(Builder set) {
        this.state = set.state;
        this.nonce = set.nonce;
        this.codeVerifier = set.codeVerifier;
        this.redirectUri = set.redirectUri;
        this.expiresAt = set.expiresAt;
    }

    /** Makes a PendingSignIn, for example from your own store. */
    public static Builder builder() {
        return new Builder();
    }

    public String state() {
        return state;
    }

    public String nonce() {
        return nonce;
    }

    public String codeVerifier() {
        return codeVerifier;
    }

    public String redirectUri() {
        return redirectUri;
    }

    public long expiresAt() {
        return expiresAt;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PendingSignIn that
            && Objects.equals(state, that.state)
            && Objects.equals(nonce, that.nonce)
            && Objects.equals(codeVerifier, that.codeVerifier)
            && Objects.equals(redirectUri, that.redirectUri)
            && expiresAt == that.expiresAt;
    }

    @Override
    public int hashCode() {
        return Objects.hash(state, nonce, codeVerifier, redirectUri, expiresAt);
    }

    @Override
    public String toString() {
        return "PendingSignIn[redirectUri=" + redirectUri + ", expiresAt=" + expiresAt + "]";
    }

    /** Sets the fields of a PendingSignIn by name; a field not set is null, or 0 for a time. */
    public static final class Builder {
        private String state;
        private String nonce;
        private String codeVerifier;
        private String redirectUri;
        private long expiresAt;

        private Builder() {}

        public Builder state(String value) {
            state = value;
            return this;
        }

        public Builder nonce(String value) {
            nonce = value;
            return this;
        }

        public Builder codeVerifier(String value) {
            codeVerifier = value;
            return this;
        }

        public Builder redirectUri(String value) {
            redirectUri = value;
            return this;
        }

        public Builder expiresAt(long value) {
            expiresAt = value;
            return this;
        }

        public PendingSignIn build() {
            return new PendingSignIn(this);
        }
    }
}

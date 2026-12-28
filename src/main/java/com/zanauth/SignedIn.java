package com.zanauth;

import java.util.Objects;

/** Authenticated result: the verified claims and the credential used. */
public final class SignedIn implements AuthResult {
    private final Claims claims;
    private final String token;

    SignedIn(Claims claims, String token) {
        this.claims = claims;
        this.token = token;
    }

    public Claims claims() {
        return claims;
    }

    public String token() {
        return token;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SignedIn that
            && Objects.equals(claims, that.claims)
            && Objects.equals(token, that.token);
    }

    @Override
    public int hashCode() {
        return Objects.hash(claims, token);
    }

    @Override
    public String toString() {
        return "SignedIn[claims=" + claims + "]";
    }
}

package com.zanauth;

import java.util.Objects;

/** Authorization URL to redirect the user to, and the pending state to store until they return. */
public final class SignInStart {
    private final String url;
    private final PendingSignIn pending;

    SignInStart(String url, PendingSignIn pending) {
        this.url = url;
        this.pending = pending;
    }

    public String url() {
        return url;
    }

    public PendingSignIn pending() {
        return pending;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SignInStart that
            && Objects.equals(url, that.url)
            && Objects.equals(pending, that.pending);
    }

    @Override
    public int hashCode() {
        return Objects.hash(url, pending);
    }

    @Override
    public String toString() {
        // The address's query holds state, nonce and any login hint.
        int query = url.indexOf('?');
        return "SignInStart[url=" + (query < 0 ? url : url.substring(0, query)) + ", pending=" + pending + "]";
    }
}

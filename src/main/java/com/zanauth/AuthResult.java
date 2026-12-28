package com.zanauth;

/** The result of {@code request.authenticate}: {@link SignedIn} or {@link SignedOut}. */
public sealed interface AuthResult permits SignedIn, SignedOut {
    default boolean isSignedIn() {
        return this instanceof SignedIn;
    }
}

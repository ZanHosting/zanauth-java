package com.zanauth;

import java.util.Objects;

/** Unauthenticated result: the error code and reason. */
public final class SignedOut implements AuthResult {
    private final String code;
    private final String reason;
    private final String requestId;

    SignedOut(String code, String reason, String requestId) {
        this.code = code;
        this.reason = reason;
        this.requestId = requestId;
    }

    public String code() {
        return code;
    }

    public String reason() {
        return reason;
    }

    public String requestId() {
        return requestId;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SignedOut that
            && Objects.equals(code, that.code)
            && Objects.equals(reason, that.reason)
            && Objects.equals(requestId, that.requestId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(code, reason, requestId);
    }

    @Override
    public String toString() {
        return "SignedOut[code=" + code + ", reason=" + reason + ", requestId=" + requestId + "]";
    }
}

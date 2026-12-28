package com.zanauth;

/** Base exception for all SDK errors. Messages never include tokens, secrets, codes, or keys. */
public class ZanAuthException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final String code;
    private final Integer status;
    private final String requestId;
    private final String oauthError;
    private final transient Object problem;

    public ZanAuthException(String code, String message) {
        this(code, message, null, null, null, null);
    }

    public ZanAuthException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(message);
        this.code = code;
        this.status = status;
        this.requestId = requestId;
        this.oauthError = oauthError;
        this.problem = problem;
    }

    /** Stable error code shared across all ZanAuth SDKs. */
    public String code() {
        return code;
    }

    /** HTTP status code, or null if no response was received from ZanAuth. */
    public Integer status() {
        return status;
    }

    public String requestId() {
        return requestId;
    }

    /** OAuth {@code error} code returned by ZanAuth (for example, {@code invalid_grant}), or null. */
    public String oauthError() {
        return oauthError;
    }

    /** Raw problem-details JSON returned for a rejected {@code api} call, including any rejected fields, or null. */
    public Object problem() {
        return problem;
    }
}

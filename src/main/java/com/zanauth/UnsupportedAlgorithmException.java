package com.zanauth;

/** Thrown when the issuer signs with an algorithm this Java runtime cannot verify. */
public class UnsupportedAlgorithmException extends TokenException {
    private static final long serialVersionUID = 1L;

    public UnsupportedAlgorithmException(String code, String message) {
        super(code, message);
    }

    public UnsupportedAlgorithmException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(code, message, status, requestId, oauthError, problem);
    }
}

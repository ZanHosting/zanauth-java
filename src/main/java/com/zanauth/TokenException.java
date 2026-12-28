package com.zanauth;

/** Thrown when a token, discovery document, or JWKS is rejected. */
public class TokenException extends ZanAuthException {
    private static final long serialVersionUID = 1L;

    public TokenException(String code, String message) {
        super(code, message);
    }

    public TokenException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(code, message, status, requestId, oauthError, problem);
    }
}

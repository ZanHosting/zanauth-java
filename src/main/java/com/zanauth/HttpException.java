package com.zanauth;

/** Thrown when ZanAuth is unreachable or returns an error response. */
public class HttpException extends ZanAuthException {
    private static final long serialVersionUID = 1L;

    public HttpException(String code, String message) {
        super(code, message);
    }

    public HttpException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(code, message, status, requestId, oauthError, problem);
    }
}

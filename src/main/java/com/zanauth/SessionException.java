package com.zanauth;

/** A session cookie or a refresh was refused. */
public class SessionException extends ZanAuthException {
    private static final long serialVersionUID = 1L;

    public SessionException(String code, String message) {
        super(code, message);
    }

    public SessionException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(code, message, status, requestId, oauthError, problem);
    }
}

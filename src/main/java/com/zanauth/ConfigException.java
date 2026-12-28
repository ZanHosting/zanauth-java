package com.zanauth;

/** Thrown when the client is misconfigured or a call requires a credential that was not supplied. */
public class ConfigException extends ZanAuthException {
    private static final long serialVersionUID = 1L;

    public ConfigException(String code, String message) {
        super(code, message);
    }

    public ConfigException(String code, String message, Integer status, String requestId, String oauthError, Object problem) {
        super(code, message, status, requestId, oauthError, problem);
    }
}

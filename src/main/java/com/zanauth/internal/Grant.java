package com.zanauth.internal;

import com.zanauth.TokenException;
import java.util.LinkedHashMap;
import java.util.Map;

/** Sends a request to the token endpoint. */
public final class Grant {
    private final Discovery discovery;
    private final ClientAuth auth;
    private final Http http;

    public Grant(Discovery discovery, ClientAuth auth, Http http) {
        this.discovery = discovery;
        this.auth = auth;
        this.http = http;
    }

    public Map<String, Object> request(Map<String, String> fields) {
        String endpoint = discovery.endpoint("token_endpoint");
        Map<String, String> form = new LinkedHashMap<>(fields);
        Map<String, String> headers = auth.apply(endpoint, form);
        Map<String, Object> data = http.json(endpoint, "POST", headers, form);
        if (!(data.get("access_token") instanceof String token && !token.isEmpty()
            && data.get("expires_in") instanceof Long seconds && seconds > 0)) {
            throw new TokenException("invalid_token", "The token answer is missing access_token or expires_in.");
        }
        return data;
    }
}

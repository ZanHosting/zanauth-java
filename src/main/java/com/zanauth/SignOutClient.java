package com.zanauth;

import com.zanauth.internal.Discovery;
import com.zanauth.internal.Http;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Builds ZanAuth's end-session URL with {@code client_id}, plus {@code id_token_hint} when the
 * session includes an ID token (public apps) to skip the confirmation prompt.
 */
public final class SignOutClient {
    private final String issuer;
    private final String clientId;
    private final Discovery discovery;

    SignOutClient(String issuer, String clientId, Discovery discovery) {
        this.issuer = issuer;
        this.clientId = clientId;
        this.discovery = discovery;
    }

    public String url(Session session) {
        return url(session, null);
    }

    public String url(Session session, String returnTo) {
        String endpoint = discovery.endpoint("end_session_endpoint");
        Map<String, String> params = new LinkedHashMap<>();
        params.put("client_id", clientId);
        if (returnTo != null && !returnTo.isEmpty()) {
            params.put("post_logout_redirect_uri", returnTo);
        }
        if (session != null && session.idToken() != null && !session.idToken().isEmpty() && issuer.equals(session.issuer())) {
            params.put("id_token_hint", session.idToken());
        }
        return endpoint + (endpoint.contains("?") ? "&" : "?") + Http.form(params);
    }
}

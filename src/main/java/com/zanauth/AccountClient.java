package com.zanauth;

import com.zanauth.api.Api;
import com.zanauth.internal.ApiTransport;
import com.zanauth.internal.Discovery;
import com.zanauth.internal.Http;
import java.util.Map;

/**
 * Hosted account page, userinfo, and account API calls.
 *
 * <p>Account API calls require an account token—a token issued to a program for its own account
 * using its own credentials, never an organization API key or a user's sign-in token. Obtain one
 * with {@code client.machine.token(List.of(), client.account.url())}.
 */
public final class AccountClient extends Api.AccountApi {
    private final Discovery discovery;
    private final Http http;

    AccountClient(Discovery discovery, Http http) {
        super(accountToken -> {
            String token = given(accountToken);
            return new ApiTransport(discovery.endpoint("za_account_endpoint"), () -> token, http);
        });
        this.discovery = discovery;
        this.http = http;
    }

    /** URL of ZanAuth's hosted account page. */
    public String url() {
        return discovery.endpoint("za_account_endpoint");
    }

    /** Returns the claims about the user represented by the given access token. */
    public Map<String, Object> userinfo(String accessToken) {
        Map<String, String> headers = Map.of("Authorization", "Bearer " + given(accessToken));
        return http.json(discovery.endpoint("userinfo_endpoint"), "GET", headers, null);
    }

    private static String given(String token) {
        if (token == null || token.isEmpty()) {
            throw new ConfigException("missing_credential", "This call needs a token.");
        }
        return token;
    }
}

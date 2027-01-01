package com.zanauth;

import com.zanauth.api.Api;
import com.zanauth.internal.ApiTransport;
import com.zanauth.internal.ClientAuth;
import com.zanauth.internal.Discovery;
import com.zanauth.internal.Grant;
import com.zanauth.internal.Http;
import com.zanauth.internal.Transport;
import java.time.Duration;
import java.util.List;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** Thread-safe client for a single ZanAuth issuer. */
public final class Client {
    public static final String VERSION = "2026.12.1";

    public final SignInClient signIn;
    public final SessionClient session;
    public final SignOutClient signOut;
    public final TokensClient tokens;
    public final RequestClient request;
    public final MachineClient machine;
    public final AccountClient account;
    /** Customer-area API client. */
    public final Api api;

    public static Builder builder(String issuer, String clientId) {
        return new Builder(issuer, clientId);
    }

    private Client(Builder set) {
        String issuer = set.issuer;
        // Compared strictly against `iss`, so keep it exactly as configured.
        if (issuer == null || !Http.secure(issuer, true) || issuer.endsWith("/") || issuer.contains("?") || issuer.contains("#")) {
            throw new ConfigException("invalid_config", "The issuer is an https URL without a trailing slash (http only on this machine).");
        }
        if (set.clientId == null || set.clientId.isEmpty()) {
            throw new ConfigException("invalid_config", "clientId is empty.");
        }
        Http http = new Http(set.timeout, set.transport != null ? set.transport : Transport.platform());
        ClientAuth auth = new ClientAuth(set.clientId, set.secret, set.key, set.key == null ? null : set.key::sign, set.clock);
        Discovery discovery = new Discovery(issuer, http, set.cache, set.clock);
        Grant grant = new Grant(discovery, auth, http);
        tokens = new TokensClient(issuer, auth, discovery, http, set.clock);
        signIn = new SignInClient(issuer, auth, discovery, grant, tokens, set.clock);
        session = new SessionClient(grant, tokens, set.clock, !auth.confidential());
        signOut = new SignOutClient(issuer, set.clientId, discovery);
        request = new RequestClient(tokens, session, auth);
        machine = new MachineClient(issuer, auth, grant, set.cache, set.clock);
        account = new AccountClient(discovery, http);
        String apiUrl = set.apiUrl;
        Supplier<String> apiToken = set.apiToken != null ? set.apiToken : () -> machine.token(List.of(), apiUrl).token();
        api = new Api(new ApiTransport(apiUrl, apiToken, http));
    }

    /** Configuration builder for {@link Client}. Public apps omit both secret and key. */
    public static final class Builder {
        private final String issuer;
        private final String clientId;
        private String secret;
        private PrivateKey key;
        private Cache cache = new MemoryCache();
        private Duration timeout = Duration.ofSeconds(15);
        private String apiUrl = "https://zanauth.com";
        private Supplier<String> apiToken;
        private LongSupplier clock = () -> System.currentTimeMillis() / 1000;
        private Transport transport;

        private Builder(String issuer, String clientId) {
            this.issuer = issuer;
            this.clientId = clientId;
        }

        public Builder clientSecret(String value) {
            secret = value;
            return this;
        }

        public Builder privateKey(PrivateKey value) {
            key = value;
            return this;
        }

        public Builder cache(Cache value) {
            cache = value;
            return this;
        }

        public Builder timeout(Duration value) {
            timeout = value;
            return this;
        }

        public Builder apiUrl(String value) {
            apiUrl = value;
            return this;
        }

        /** Bearer token provider for {@code api} calls. If omitted, the client uses its own machine token. */
        public Builder apiToken(Supplier<String> value) {
            apiToken = value;
            return this;
        }

        /** Clock returning the current time in Unix seconds. */
        public Builder clock(LongSupplier value) {
            clock = value;
            return this;
        }

        /** The tests' way to choose the HTTP transport. */
        Builder transport(Transport value) {
            transport = value;
            return this;
        }

        public Client build() {
            return new Client(this);
        }
    }
}

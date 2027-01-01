package com.zanauth;

import com.zanauth.internal.Base64Url;
import com.zanauth.internal.Grant;
import com.zanauth.internal.Json;
import com.zanauth.internal.Random;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Sealed session cookies (compatible across all ZanAuth SDKs) and token refresh.
 * Each cookie value is unpadded base64url encoding of: version byte {@code 0x01},
 * a 12-byte random nonce, and the AES-256-GCM ciphertext with its 16-byte tag,
 * using the cookie name as additional authenticated data. Values longer than
 * 3,800 characters are split across {@code name} and {@code name.1}.
 */
public final class SessionClient {
    public static final String SESSION_COOKIE = "za_session";
    public static final String PENDING_COOKIE = "za_pending";
    private static final int COOKIE_CHARS = 3800;

    private final Grant grant;
    private final TokensClient tokens;
    private final LongSupplier clock;
    private final boolean keepIdToken;

    SessionClient(Grant grant, TokensClient tokens, LongSupplier clock, boolean keepIdToken) {
        this.grant = grant;
        this.tokens = tokens;
        this.clock = clock;
        this.keepIdToken = keepIdToken;
    }

    /** Generates a new random session key. */
    public static byte[] generateSessionKey() {
        return Random.bytes(32);
    }

    /** Returns every cookie name a session or pending sign-in may use, for clearing them. */
    public static List<String> cookieNames(String cookieName) {
        return List.of(cookieName, cookieName + ".1");
    }

    /** Seals the session using the first key in {@code keys}. */
    public SealedCookies seal(Session session, List<byte[]> keys) {
        return seal(session, keys, SESSION_COOKIE);
    }

    public SealedCookies seal(Session session, List<byte[]> keys, String cookieName) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", session.accessToken());
        body.put("access_token_ends", session.accessTokenExpiresAt());
        body.put("refresh_token", session.refreshToken() == null ? "" : session.refreshToken());
        if (session.subject() != null && !session.subject().isEmpty()) {
            body.put("sub", session.subject());
        }
        if (session.issuer() != null && !session.issuer().isEmpty()) {
            body.put("iss", session.issuer());
        }
        body.put("ends", session.expiresAt());
        return sealed(body, keys, cookieName);
    }

    public SealedCookies seal(PendingSignIn pending, List<byte[]> keys) {
        return seal(pending, keys, PENDING_COOKIE);
    }

    public SealedCookies seal(PendingSignIn pending, List<byte[]> keys, String cookieName) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", pending.state());
        body.put("nonce", pending.nonce());
        body.put("code_verifier", pending.codeVerifier());
        body.put("redirect_uri", pending.redirectUri());
        body.put("ends", pending.expiresAt());
        return sealed(body, keys, cookieName);
    }

    /** Opens the session from the request's cookies by name, trying each key in order for rotation. */
    public Session open(Map<String, String> cookies, List<byte[]> keys) {
        return open(cookies, keys, SESSION_COOKIE);
    }

    public Session open(Map<String, String> cookies, List<byte[]> keys, String cookieName) {
        return session(unseal(values(cookies, cookieName), keys, cookieName));
    }

    /** Opens a single, already-reassembled sealed value. */
    public Session open(String value, List<byte[]> keys) {
        return open(value, keys, SESSION_COOKIE);
    }

    public Session open(String value, List<byte[]> keys, String cookieName) {
        return session(unseal(value == null ? List.of() : List.of(value), keys, cookieName));
    }

    public PendingSignIn openPending(Map<String, String> cookies, List<byte[]> keys) {
        return openPending(cookies, keys, PENDING_COOKIE);
    }

    public PendingSignIn openPending(Map<String, String> cookies, List<byte[]> keys, String cookieName) {
        Map<String, Object> body = unseal(values(cookies, cookieName), keys, cookieName, "pending_expired");
        if (body.get("state") instanceof String state && body.get("nonce") instanceof String nonce
            && body.get("code_verifier") instanceof String verifier && body.get("redirect_uri") instanceof String redirectUri) {
            return PendingSignIn.builder().state(state).nonce(nonce).codeVerifier(verifier).redirectUri(redirectUri)
                .expiresAt((Long) body.get("ends")).build();
        }
        throw new SessionException("invalid_session", "This cookie does not hold a pending sign-in.");
    }

    /** Exchanges the session's refresh token for fresh tokens (refresh tokens rotate on use). */
    public Session refresh(Session session) {
        return refresh(session, null);
    }

    /**
     * Refreshes, telling ZanAuth the visitor's address, which it needs when the IP address check is on.
     * A null {@code clientIp} sends none.
     */
    public Session refresh(Session session, String clientIp) {
        Map<String, String> form = new LinkedHashMap<>(TokensClient.clientIpField(clientIp));
        if (session.refreshToken() == null) {
            throw new SessionException("invalid_session", "The session has no refresh token.");
        }
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", session.refreshToken());
        Map<String, Object> data = grant.request(form);
        Claims claims = null;
        if (data.get("id_token") instanceof String idToken && !idToken.isEmpty()) {
            claims = tokens.verifyRefreshedIdToken(idToken);
            // OpenID Connect Core §12.2: must match the same subject and issuer as the session.
            // A session without a subject cannot prove the refreshed token is for the same user.
            if (session.subject() == null || session.subject().isEmpty()
                || !claims.subject().equals(session.subject()) || !claims.issuer().equals(session.issuer())) {
                throw new SessionException("subject_mismatch", "The refreshed ID token names another subject or issuer.");
            }
        }
        return fromAnswer(data, clock.getAsLong(), claims, session, keepIdToken);
    }

    static Session fromAnswer(Map<String, Object> data, long now, Claims claims, Session previous, boolean keepIdToken) {
        // Preserve the previous expiration if the refresh response omits za_session_exp.
        long ends = data.get("za_session_exp") instanceof Long given ? given : previous == null ? 0 : previous.expiresAt();
        if (ends <= 0) {
            throw new SessionException("invalid_token", "The token answer is missing za_session_exp.");
        }
        String refresh = data.get("refresh_token") instanceof String text && !text.isEmpty()
            ? text
            : previous == null ? null : previous.refreshToken();
        return Session.builder()
            .accessToken((String) data.get("access_token"))
            .accessTokenExpiresAt(now + (Long) data.get("expires_in"))
            .refreshToken(refresh)
            .subject(claims != null ? claims.subject() : previous == null ? null : previous.subject())
            .issuer(claims != null ? claims.issuer() : previous == null ? null : previous.issuer())
            .expiresAt(ends)
            .claims(claims)
            .idToken(!keepIdToken ? null
                : data.get("id_token") instanceof String token && !token.isEmpty() ? token
                : previous == null ? null : previous.idToken())
            .build();
    }

    private static Session session(Map<String, Object> body) {
        if (!(body.get("access_token") instanceof String token && body.get("access_token_ends") instanceof Long tokenEnds)) {
            throw new SessionException("invalid_session", "This cookie does not hold a session.");
        }
        return Session.builder().accessToken(token).accessTokenExpiresAt(tokenEnds).refreshToken(text(body, "refresh_token"))
            .subject(text(body, "sub")).issuer(text(body, "iss")).expiresAt((Long) body.get("ends")).build();
    }

    private static String text(Map<String, Object> body, String name) {
        return body.get(name) instanceof String text && !text.isEmpty() ? text : null;
    }

    private SealedCookies sealed(Map<String, Object> body, List<byte[]> keys, String cookieName) {
        byte[] nonce = Random.bytes(12);
        byte[] sealed;
        try {
            sealed = cipher(Cipher.ENCRYPT_MODE, checked(keys).get(0), nonce, cookieName)
                .doFinal(Json.write(body).getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException error) {
            throw new ConfigException("invalid_config", "This Java cannot seal with AES-256-GCM.");
        }
        byte[] whole = new byte[13 + sealed.length];
        whole[0] = 1;
        System.arraycopy(nonce, 0, whole, 1, 12);
        System.arraycopy(sealed, 0, whole, 13, sealed.length);
        String value = Base64Url.encode(whole);
        List<String> names = cookieNames(cookieName);
        if (value.length() > names.size() * COOKIE_CHARS) {
            throw new ConfigException("invalid_config",
                "The organization's signing algorithm makes this session too large for cookies; keep it in the app's own store.");
        }
        Map<String, String> cookies = new LinkedHashMap<>();
        List<String> clear = new ArrayList<>();
        for (int i = 0; i < names.size(); i++) {
            int from = i * COOKIE_CHARS;
            if (from < value.length()) {
                cookies.put(names.get(i), value.substring(from, Math.min(value.length(), from + COOKIE_CHARS)));
            } else {
                clear.add(names.get(i));
            }
        }
        return new SealedCookies(cookies, clear);
    }

    private static Cipher cipher(int mode, byte[] key, byte[] nonce, String cookieName) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(cookieName.getBytes(StandardCharsets.UTF_8));
        return cipher;
    }

    private static List<byte[]> checked(List<byte[]> keys) {
        if (keys == null || keys.isEmpty() || keys.stream().anyMatch(key -> key == null || key.length != 32)) {
            throw new SessionException("invalid_config", "A session key is 32 random bytes; give one or a list of them.");
        }
        return keys;
    }

    /**
     * Returns candidate sealed values from the request: first the two cookies
     * concatenated, then the first cookie alone (in case a leftover {@code name.1}
     * remains from a previously larger session).
     */
    private static List<String> values(Map<String, String> cookies, String cookieName) {
        String first = cookies.get(cookieName);
        if (first == null) {
            return List.of();
        }
        String rest = cookies.get(cookieName + ".1");
        return rest == null ? List.of(first) : List.of(first + rest, first);
    }

    private Map<String, Object> unseal(List<String> values, List<byte[]> keys, String cookieName) {
        return unseal(values, keys, cookieName, "token_expired");
    }

    /** {@code ended} is the error code for a cookie whose time has passed. */
    private Map<String, Object> unseal(List<String> values, List<byte[]> keys, String cookieName, String ended) {
        List<byte[]> usable = checked(keys);
        byte[] plain = null;
        for (String value : values) {
            byte[] raw = Base64Url.decode(value);
            if (raw == null || raw.length < 29 || raw[0] != 1) {
                continue;
            }
            for (int i = 0; i < usable.size() && plain == null; i++) {
                try {
                    plain = cipher(Cipher.DECRYPT_MODE, usable.get(i), Arrays.copyOfRange(raw, 1, 13), cookieName)
                        .doFinal(raw, 13, raw.length - 13);
                } catch (GeneralSecurityException another) {
                    // Try the next key.
                }
            }
            if (plain != null) {
                break;
            }
        }
        if (plain == null) {
            throw new SessionException("invalid_session", "The cookie could not be opened.");
        }
        Map<String, Object> body = Json.object(new String(plain, StandardCharsets.UTF_8));
        if (body == null || !(body.get("ends") instanceof Long ends)) {
            throw new SessionException("invalid_session", "The cookie does not say when it ends.");
        }
        if (clock.getAsLong() >= ends) {
            throw new SessionException(ended, "The cookie has ended.");
        }
        return body;
    }
}

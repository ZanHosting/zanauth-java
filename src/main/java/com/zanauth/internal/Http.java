package com.zanauth.internal;

import com.zanauth.Client;
import com.zanauth.ConfigException;
import com.zanauth.HttpException;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** Outbound HTTP helpers. Neither requests nor responses are logged. */
public final class Http {
    private static final List<String> LOCAL_HOSTS = List.of("localhost", "127.0.0.1", "[::1]");

    private final Duration timeout;
    private final Transport transport;

    public Http(Duration timeout, Transport transport) {
        this.timeout = timeout;
        this.transport = transport;
    }

    /** Returns true for HTTPS URLs, or local HTTP URLs when allowed. */
    public static boolean secure(String url, boolean allowLocal) {
        try {
            URI uri = new URI(url);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            return !host.isEmpty()
                && (scheme.equals("https") || allowLocal && scheme.equals("http") && LOCAL_HOSTS.contains(host));
        } catch (URISyntaxException error) {
            return false;
        }
    }

    public Transport.Answer send(String method, String url, Map<String, String> headers, byte[] body, int limit) {
        if (!secure(url, true)) {
            throw new ConfigException("invalid_config", "ZanAuth is only asked over https (http only on this machine).");
        }
        Map<String, String> lines = new LinkedHashMap<>();
        lines.put("User-Agent", "zanauth-java/" + Client.VERSION);
        lines.put("Accept", "application/json");
        lines.putAll(headers);
        Transport.Answer answer;
        try {
            answer = transport.send(method, URI.create(url), lines, body, limit, timeout);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new HttpException("network_error", "Interrupted while asking ZanAuth.");
        } catch (IOException | IllegalArgumentException error) {
            // Omit the underlying cause because it may contain header values.
            throw new HttpException("network_error", "Could not reach ZanAuth (" + error.getClass().getSimpleName() + ").");
        }
        if (answer.large()) {
            throw new HttpException("http_error", "ZanAuth's answer is too large.", answer.status(), requestId(answer.headers()), null, null);
        }
        return answer;
    }

    public static String requestId(Map<String, String> headers) {
        String id = headers.get("x-request-id");
        if (id == null) {
            id = headers.get("x-zan-request-id");
        }
        return id == null ? headers.get("request-id") : id;
    }

    public static String form(Map<String, String> fields) {
        return fields.entrySet().stream()
            .map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
            .collect(Collectors.joining("&"));
    }

    public static String encode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8");
        } catch (java.io.UnsupportedEncodingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Fetches a JSON object from discovery, JWKS, token, or introspection endpoints. */
    public Map<String, Object> json(String url, String method, Map<String, String> headers, Map<String, String> form) {
        Map<String, String> sent = new LinkedHashMap<>(headers);
        byte[] body = null;
        if (form != null) {
            sent.put("Content-Type", "application/x-www-form-urlencoded");
            body = form(form).getBytes(StandardCharsets.UTF_8);
        }
        Transport.Answer answer = send(method, url, sent, body, 1 << 20);
        Map<String, Object> data = Json.object(new String(answer.body(), StandardCharsets.UTF_8));
        String requestId = requestId(answer.headers());
        int status = answer.status();
        if (status < 200 || status > 299) {
            String error = data != null && data.get("error") instanceof String text ? text : null;
            String message = data != null && data.get("error_description") instanceof String text
                ? text
                : "HTTP " + status + " from ZanAuth.";
            throw new HttpException(error == null ? "http_error" : "oauth_error", message, status, requestId, error, null);
        }
        if (data == null) {
            throw new HttpException("http_error", "ZanAuth returned no JSON object.", status, requestId, null, null);
        }
        return data;
    }
}

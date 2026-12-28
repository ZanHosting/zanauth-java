package com.zanauth.internal;

import java.util.stream.Collectors;
import java.util.ArrayList;
import com.zanauth.ConfigException;
import com.zanauth.HttpException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.function.Supplier;

/** Hand-written helpers for {@code client.api} that send generated requests to ZanAuth. */
public final class ApiTransport {
    private static final int MAX_BYTES = 8 << 20;

    private final String base;
    private final Supplier<String> token;
    private final Http http;

    public ApiTransport(String apiUrl, Supplier<String> token, Http http) {
        this.base = apiUrl.replaceAll("/+$", "");
        this.token = token;
        this.http = http;
        if (!Http.secure(base, true)) {
            throw new ConfigException("invalid_config", "The API address is an https URL (http only on this machine).");
        }
    }

    /** Escapes a path segment and rejects values that could traverse to another route. */
    public static String segment(String value) {
        if (value == null || value.isEmpty() || value.equals(".") || value.equals("..")) {
            throw new ConfigException("invalid_config", "An id in the path is empty or not an id.");
        }
        return Http.encode(value).replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    /** The optional query values with the ones a call's own arguments give. */
    public static Map<String, String> query(Map<String, String> optional, Map<String, String> needed) {
        Map<String, String> all = new LinkedHashMap<>();
        if (optional != null) {
            all.putAll(optional);
        }
        all.putAll(needed);
        return all;
    }

    public Object request(String method, String path, Object body, Map<String, String> query, String idempotencyKey, boolean read) {
        String url = base + path;
        if (query != null) {
            Map<String, String> asked = new LinkedHashMap<>(query);
            asked.values().removeIf(value -> value == null);
            if (!asked.isEmpty()) {
                url += "?" + Http.form(asked);
            }
        }
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + token.get());
        byte[] json = null;
        if (body != null) {
            json = Json.write(body).getBytes(StandardCharsets.UTF_8);
            headers.put("Content-Type", "application/json");
        }
        if (!method.equals("GET") && !read) {
            headers.put("Idempotency-Key", idempotencyKey != null ? idempotencyKey : UUID.randomUUID().toString());
        }
        return send(method, url, headers, json, true);
    }

    /** Lazily yields every row from a paginated search, one page at a time. */
    public Iterable<Object> pages(String path, Map<String, Object> body, Map<String, String> query) {
        Map<String, Object> asked = body == null ? Map.of() : body;
        return () -> new Iterator<>() {
            private Long page = asked.get("page") instanceof Number number ? number.longValue() : 1L;
            private Iterator<?> rows = List.of().iterator();

            @Override
            public boolean hasNext() {
                while (!rows.hasNext() && page != null) {
                    Map<String, Object> one = new LinkedHashMap<>(asked);
                    one.put("page", page);
                    Map<String, Object> answer = Json.asObject(request("POST", path, one, query, null, true));
                    if (answer == null || !(answer.get("rows") instanceof List<?> found)) {
                        throw new HttpException("http_error", "ZanAuth's search answered no rows.");
                    }
                    rows = found.iterator();
                    Map<String, Object> pagination = Json.asObject(answer.get("pagination"));
                    Long after = pagination != null && pagination.get("next_page") instanceof Long next ? next : null;
                    page = after != null && after > page ? after : null;
                }
                return rows.hasNext();
            }

            @Override
            public Object next() {
                if (!hasNext()) {
                    throw new NoSuchElementException();
                }
                return rows.next();
            }
        };
    }

    private Object send(String method, String url, Map<String, String> headers, byte[] body, boolean follow) {
        Transport.Answer answer = http.send(method, url, headers, body, MAX_BYTES);
        int status = answer.status();
        String moved = answer.headers().get("location");
        String location = moved == null ? null : resolve(url, moved);
        String raw = new String(answer.body(), StandardCharsets.UTF_8);
        String requestId = Http.requestId(answer.headers());
        if (status >= 200 && status <= 299) {
            if (status == 204) {
                return null;
            }
            if (raw.isEmpty()) {
                // Create responses have no body, only the Location header of the new resource.
                if (location == null) {
                    return null;
                }
                String path = URI.create(location).getPath().replaceAll("/+$", "");
                return Map.of("id", path.substring(path.lastIndexOf('/') + 1), "location", location);
            }
            try {
                return Json.parse(raw);
            } catch (IllegalArgumentException error) {
                throw new HttpException("http_error", "ZanAuth returned a non-JSON response.", status, requestId, null, null);
            }
        }
        if (status == 303 && location != null) {
            return Map.of("location", location);
        }
        // Follow the redirect manually so the bearer token never leaves ZanAuth's host.
        if (status == 307 && location != null && follow && origin(location).equals(origin(base))) {
            return send(method, location, headers, body, false);
        }
        Map<String, Object> problem = Json.object(raw);
        String message = "HTTP " + status + " from ZanAuth.";
        for (String name : new String[] {"detail", "error_description", "title"}) {
            if (problem != null && problem.get(name) instanceof String text && !text.isEmpty()) {
                message = text;
                break;
            }
        }
        if (status == 422 && problem != null) {
            message = withFields(message, problem.get("errors"));
        }
        throw new HttpException("http_error", message, status, requestId, null, problem);
    }

    /** A refused input's message goes on to name each field and say what is wrong with it, the first ten of them. */
    private static String withFields(String message, Object errors) {
        List<String> fields = new ArrayList<>();
        if (errors instanceof Map<?, ?> parts) {
            parts.forEach((part, value) -> {
                if (part.equals("body")) {
                    bodyFields(value, "", fields);
                } else if (part.equals("parameters") && value instanceof List<?> list) {
                    for (Object one : list) {
                        if (one instanceof Map<?, ?> parameter) {
                            addField(fields, String.valueOf(parameter.get("name")), parameter.get("messages"));
                        }
                    }
                }
            });
        }
        if (fields.isEmpty()) {
            return message;
        }
        String more = fields.size() > 10 ? "; and " + (fields.size() - 10) + " more." : "";
        return message + " " + String.join("; ", fields.subList(0, Math.min(10, fields.size()))) + more;
    }

    private static void bodyFields(Object node, String path, List<String> fields) {
        if (node instanceof Map<?, ?> map) {
            addField(fields, path, map.get("messages"));
            if (map.get("children") instanceof Map<?, ?> children) {
                children.forEach((key, child) -> bodyFields(child, path.isEmpty() ? String.valueOf(key) : path + "." + key, fields));
            }
        }
    }

    private static void addField(List<String> fields, String name, Object messages) {
        if (messages instanceof List<?> list && !list.isEmpty()) {
            String text = list.stream().map(String::valueOf).collect(Collectors.joining(" "));
            fields.add(name.isEmpty() ? text : name + ": " + text);
        }
    }

    private static String origin(String url) {
        try {
            URI uri = new URI(url);
            return (uri.getScheme() + "://" + uri.getHost()).toLowerCase(java.util.Locale.ROOT) + ":" + uri.getPort();
        } catch (URISyntaxException error) {
            return "";
        }
    }

    /** ZanAuth's Location header may be a full URL or a relative path. */
    private static String resolve(String url, String location) {
        try {
            return URI.create(url).resolve(location).toString();
        } catch (IllegalArgumentException error) {
            return null;
        }
    }
}

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.zanauth.internal.Json;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/** Local mock ZanAuth server used by {@link Offline}. */
final class FakeIssuer implements AutoCloseable {
    record Call(String method, String path, String authorization, String key, String agent, String body) {}

    final List<Call> log = java.util.Collections.synchronizedList(new ArrayList<>());
    final Map<String, Integer> broken = new ConcurrentHashMap<>();
    volatile Map<String, Object> discovery = Map.of();
    volatile List<Object> keys = List.of();
    volatile Map<String, Object> token = Map.of();
    volatile int tokenStatus = 200;
    volatile Map<String, Object> introspection = Map.of();
    final String issuer;
    private final HttpServer server;

    FakeIssuer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(8, task -> {
            Thread thread = new Thread(task);
            thread.setDaemon(true);
            return thread;
        }));
        issuer = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/", this::handle);
        server.start();
    }

    List<Call> calls(String path) {
        synchronized (log) {
            return log.stream().filter(call -> path == null || call.path().equals(path)).toList();
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getRawPath();
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        var headers = exchange.getRequestHeaders();
        log.add(new Call(exchange.getRequestMethod(), path, headers.getFirst("Authorization"),
            headers.getFirst("Idempotency-Key"), headers.getFirst("User-Agent"), body));
        if (broken.containsKey(path)) {
            answer(exchange, broken.get(path), Map.of("error", "server_error"), null);
            return;
        }
        switch (path) {
            case "/.well-known/openid-configuration" -> {
                var document = new java.util.LinkedHashMap<String, Object>();
                document.put("issuer", issuer);
                for (String[] endpoint : new String[][] {{"authorization_endpoint", "authorize"}, {"token_endpoint", "token"},
                    {"jwks_uri", "jwks"}, {"introspection_endpoint", "introspect"}, {"end_session_endpoint", "logout"},
                    {"za_account_endpoint", "account"}, {"userinfo_endpoint", "userinfo"}}) {
                    document.put(endpoint[0], issuer + "/" + endpoint[1]);
                }
                document.put("id_token_signing_alg_values_supported",
                    List.of("EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "PS512"));
                document.put("authorization_response_iss_parameter_supported", true);
                document.putAll(discovery);
                answer(exchange, 200, document, null);
            }
            case "/jwks" -> answer(exchange, 200, Map.of("keys", keys), null);
            case "/token" -> answer(exchange, tokenStatus, token, null);
            case "/introspect" -> answer(exchange, 200, introspection, null);
            case "/redirect" -> answer(exchange, 302, null, issuer + "/jwks");
            case "/large" -> answer(exchange, 200, "a".repeat(2 << 20), null);
            case "/slow" -> {
                exchange.sendResponseHeaders(200, 0);
                try (OutputStream out = exchange.getResponseBody()) {
                    for (int i = 0; i < 20; i++) {
                        out.write(' ');
                        out.flush();
                        Thread.sleep(200);
                    }
                } catch (InterruptedException | IOException gone) {
                    // The client disconnected.
                }
            }
            case "/galaxies/made" -> answer(exchange, 201, null, "/galaxies/42");
            case "/galaxies/empty" -> answer(exchange, 204, null, null);
            case "/galaxies/see" -> answer(exchange, 303, null, "https://elsewhere.example/thing");
            case "/galaxies/moved" -> answer(exchange, 307, null, "/galaxies/there");
            case "/galaxies/away" -> answer(exchange, 307, null, "http://localhost:1/galaxies");
            case "/galaxies/refused" -> answer(exchange, 422,
                Map.of("title", "No", "detail", "The name is taken.", "errors", List.of("name")), null);
            case "/galaxies/refused-input" -> answer(exchange, 422, refusedInput().get("answer"), null);
            case "/galaxies/search" -> {
                long page = (Long) Json.object(body).get("page");
                var pagination = new java.util.HashMap<String, Object>();
                pagination.put("next_page", page < 3 ? page + 1 : null);
                answer(exchange, 200, Map.of("rows", List.of("row" + page), "pagination", pagination), null);
            }
            case "/account/credentials/search" -> {
                var pagination = new java.util.HashMap<String, Object>();
                pagination.put("next_page", null);
                answer(exchange, 200, Map.of("rows", List.of(), "pagination", pagination), null);
            }
            default -> answer(exchange, 200, Map.of("path", path), null);
        }
    }

    private static void answer(HttpExchange exchange, int status, Object body, String location) throws IOException {
        byte[] bytes = body == null ? new byte[0]
            : (body instanceof String text ? text : Json.write(body)).getBytes(StandardCharsets.UTF_8);
        if (location != null) {
            exchange.getResponseHeaders().set("Location", location);
        }
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        } catch (IOException gone) {
            // A client rejecting an oversized body stops reading early.
        }
        exchange.close();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    static Map<String, Object> refusedInput() {
        try {
            return Json.object(java.nio.file.Files.readString(java.nio.file.Path.of("src/test/resources/refused-input.json")));
        } catch (java.io.IOException error) {
            throw new java.io.UncheckedIOException(error);
        }
    }
}

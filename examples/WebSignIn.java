// Example: web app that signs users in with ZanAuth.
//   ./build.sh && java -cp build/zanauth.jar examples/WebSignIn.java
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.zanauth.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

public class WebSignIn {
    static final Client client = Client.builder(System.getenv("ZANAUTH_ISSUER"), System.getenv("ZANAUTH_CLIENT_ID"))
        .clientSecret(System.getenv("ZANAUTH_CLIENT_SECRET")).build();
    // 32 random bytes, stored alongside the app's other secrets: openssl rand -base64 32
    static final List<byte[]> keys = List.of(Base64.getDecoder().decode(System.getenv("ZANAUTH_SESSION_KEY")));
    static final String APP = "http://localhost:8765";

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("localhost", 8765), 0);
        server.createContext("/", WebSignIn::handle);
        server.start();
        System.out.println(APP);
    }

    static void cookie(HttpExchange exchange, String name, String value, long seconds) {
        // Mark cookies Secure everywhere except plain http://localhost, where Safari drops Secure cookies.
        String secure = APP.startsWith("http://localhost") ? "" : "; Secure";
        exchange.getResponseHeaders().add("Set-Cookie",
            name + "=" + value + "; Path=/; HttpOnly; SameSite=Lax" + secure + "; Max-Age=" + seconds);
    }

    // A sealed session can span two cookies; any leftover cookie is cleared.
    static void keep(HttpExchange exchange, SealedCookies sealed, long ends) {
        long seconds = ends - System.currentTimeMillis() / 1000;
        sealed.cookies().forEach((name, value) -> cookie(exchange, name, value, seconds));
        sealed.clear().forEach(name -> cookie(exchange, name, "", 0));
    }

    static void forget(HttpExchange exchange, String cookieName) {
        SessionClient.cookieNames(cookieName).forEach(name -> cookie(exchange, name, "", 0));
    }

    static void handle(HttpExchange exchange) throws IOException {
        Map<String, String> cookies = RequestClient.cookies(exchange.getRequestHeaders().getFirst("Cookie"));
        try {
            switch (exchange.getRequestURI().getPath()) {
                case "/login" -> {
                    SignInStart start = client.signIn.start(APP + "/callback");
                    keep(exchange, client.session.seal(start.pending(), keys), start.pending().expiresAt());
                    redirect(exchange, start.url());
                }
                case "/callback" -> {
                    PendingSignIn pending = client.session.openPending(cookies, keys);
                    Session session = client.signIn.finish(APP + exchange.getRequestURI(), pending);
                    forget(exchange, "za_pending");
                    keep(exchange, client.session.seal(session, keys), session.expiresAt());
                    redirect(exchange, "/");
                }
                case "/logout" -> {
                    Session session = cookies.containsKey("za_session") ? client.session.open(cookies, keys) : null;
                    forget(exchange, "za_session");
                    redirect(exchange, client.signOut.url(session, APP + "/"));
                }
                default -> {
                    if (!cookies.containsKey("za_session")) {
                        page(exchange, 200, "<a href=\"/login\">Sign in</a>");
                        return;
                    }
                    Session session = client.session.open(cookies, keys);
                    if (session.accessTokenExpiresAt() <= System.currentTimeMillis() / 1000 + 30 && session.refreshToken() != null) {
                        session = client.session.refresh(session);
                        keep(exchange, client.session.seal(session, keys), session.expiresAt());
                    }
                    Claims claims = client.tokens.verifyAccessToken(session.accessToken(), System.getenv("ZANAUTH_AUDIENCE"));
                    page(exchange, 200, "Signed in as " + escape(claims.subject()) + ". <a href=\""
                        + escape(client.account.url()) + "\">Account</a> <a href=\"/logout\">Sign out</a>");
                }
            }
        } catch (ZanAuthException error) {
            forget(exchange, "za_session");
            page(exchange, 400, escape(error.code() + ": " + error.getMessage()) + " <a href=\"/login\">Sign in again</a>");
        }
    }

    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    static void redirect(HttpExchange exchange, String to) throws IOException {
        exchange.getResponseHeaders().set("Location", to);
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    static void page(HttpExchange exchange, int status, String html) throws IOException {
        byte[] body = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }
}

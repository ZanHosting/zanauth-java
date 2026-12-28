// Example: protect an API by verifying callers' access tokens.
//   ./build.sh && java -cp build/zanauth.jar examples/ProtectApi.java
import com.sun.net.httpserver.HttpServer;
import com.zanauth.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;

public class ProtectApi {
    public static void main(String[] args) throws IOException {
        // Share one Client across the app so discovery metadata and signing keys stay cached.
        Client client = Client.builder(System.getenv("ZANAUTH_ISSUER"), System.getenv("ZANAUTH_CLIENT_ID")).build();
        HttpServer server = HttpServer.create(new InetSocketAddress("localhost", 8766), 0);
        server.createContext("/", exchange -> {
            AuthResult result = client.request.authenticate(exchange.getRequestHeaders()::getFirst, System.getenv("ZANAUTH_AUDIENCE"));
            int status = 200;
            String body;
            if (result instanceof SignedIn in) {
                body = "{\"subject\":\"" + in.claims().subject() + "\"}";
            } else {
                status = 401;
                exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                body = "{\"error\":\"" + ((SignedOut) result).code() + "\"}";
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        System.out.println("http://localhost:8766");
    }
}

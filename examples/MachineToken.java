// Example: obtain a machine-to-machine access token using a client secret or private key.
//   ./build.sh && java -cp build/zanauth.jar examples/MachineToken.java
import com.zanauth.*;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

public class MachineToken {
    public static void main(String[] args) throws Exception {
        Client.Builder builder = Client.builder(System.getenv("ZANAUTH_ISSUER"), System.getenv("ZANAUTH_CLIENT_ID"));
        String keyFile = System.getenv("ZANAUTH_KEY_FILE");
        if (keyFile != null) {
            builder.privateKey(new PrivateKey(Files.readString(Path.of(keyFile)), "EdDSA"));
        } else {
            builder.clientSecret(System.getenv("ZANAUTH_CLIENT_SECRET"));
        }
        AccessToken token = builder.build().machine.token(List.of(), System.getenv("ZANAUTH_AUDIENCE"));
        System.out.println("A token until " + Instant.ofEpochSecond(token.expiresAt()));
        // Set EXAMPLE_API_URL to the address of an API, such as example ProtectApi's http://localhost:8766/, to send
        // it the token. Never log or print the token.
        String api = System.getenv("EXAMPLE_API_URL");
        if (api != null) {
            var request = HttpRequest.newBuilder(URI.create(api)).header("Authorization", "Bearer " + token.token()).build();
            var answer = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
            System.out.println(api + " answered " + answer.statusCode() + ": " + answer.body());
        }
    }
}

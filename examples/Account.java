// Example: fetch a service's own account and list its client secrets using an account token.
// ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.
//   ./build.sh && java -cp build/zanauth.jar examples/Account.java
import com.zanauth.*;
import java.util.List;
import java.util.Map;

public class Account {
    public static void main(String[] args) {
        Client client = Client.builder(System.getenv("ZANAUTH_ISSUER"), System.getenv("ZANAUTH_CLIENT_ID"))
            .clientSecret(System.getenv("ZANAUTH_CLIENT_SECRET"))
            .build();
        // Use the machine token whose audience is the account page—never the organization's API key.
        String accountToken = client.machine.token(List.of(), client.account.url()).token();

        Map<?, ?> account = (Map<?, ?>) client.account.get(accountToken);
        System.out.println("Account " + account.get("username") + " in " + account.get("solar_system_name"));
        for (Object row : client.account.credentials.list(accountToken, Map.of("kind", "client_secret"))) {
            Map<?, ?> credential = (Map<?, ?>) row;
            System.out.println(credential.get("credential_id") + " " + credential.get("name"));
        }
    }
}

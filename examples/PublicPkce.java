// Example: sign a user in from a CLI tool using a public app with PKCE and no client secret.
//   ./build.sh && java -cp build/zanauth.jar examples/PublicPkce.java
import com.zanauth.*;
import java.io.BufferedReader;
import java.io.InputStreamReader;

public class PublicPkce {
    public static void main(String[] args) throws Exception {
        Client client = Client.builder(System.getenv("ZANAUTH_ISSUER"), System.getenv("ZANAUTH_PUBLIC_CLIENT_ID")).build();
        SignInStart start = client.signIn.start("http://localhost:8765/callback");

        System.out.println("Open this address and sign in:\n" + start.url() + "\n");
        System.out.println("Then paste the whole address the browser was sent to:");
        String callback = new BufferedReader(new InputStreamReader(System.in)).readLine().trim();
        Session session = client.signIn.finish(callback, start.pending());

        System.out.println("Signed in as " + session.claims().subject());
    }
}

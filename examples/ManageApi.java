// Example: list an organization's apps and fetch the first one using the customer-area API.
// ZANAUTH_KEY is a static API key from your ZanAuth account, not an application secret.
// ZANAUTH_GALAXY_ID and ZANAUTH_SOLAR_SYSTEM_ID identify the organization; ZANAUTH_API_URL defaults to https://zanauth.com.
//   ./build.sh && java -cp build/zanauth.jar examples/ManageApi.java
import com.zanauth.*;
import java.util.Map;

public class ManageApi {
    public static void main(String[] args) throws Exception {
        String key = System.getenv("ZANAUTH_KEY");
        String apiUrl = System.getenv("ZANAUTH_API_URL");
        String galaxyId = System.getenv("ZANAUTH_GALAXY_ID");
        String solarSystemId = System.getenv("ZANAUTH_SOLAR_SYSTEM_ID");
        if (key == null || galaxyId == null || solarSystemId == null) {
            System.err.println("Set ZANAUTH_KEY, ZANAUTH_GALAXY_ID and ZANAUTH_SOLAR_SYSTEM_ID.");
            System.exit(1);
        }
        Client client = Client.builder("https://auth.zanauth.com", "manage")
            .apiUrl(apiUrl != null ? apiUrl : "https://zanauth.com")
            .apiToken(() -> key)
            .build();
        var planets = client.api.galaxies.solarSystems.planets;
        try {
            for (Object row : planets.list(galaxyId, solarSystemId)) {
                Map<?, ?> app = (Map<?, ?>) row;
                System.out.println(app.get("planet_id") + " " + app.get("display_name"));
                System.out.println(planets.get(galaxyId, solarSystemId, String.valueOf(app.get("planet_id"))));
                break;
            }
        } catch (HttpException error) {
            System.err.println(error.code() + " " + error.status() + ": " + error.getMessage());
            System.exit(1);
        }
    }
}

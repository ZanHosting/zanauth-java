import com.zanauth.*;
import com.zanauth.internal.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/** Offline test suite that runs without a live ZanAuth server. Run ./test.sh from the repository root. */
public final class Offline {
    static int count;
    static int failures;

    static void check(String name, boolean ok) {
        check(name, ok, "");
    }

    static void check(String name, boolean ok, String note) {
        count++;
        if (!ok) {
            failures++;
            System.out.println("FAIL " + name + "  " + note);
        }
    }

    interface Call {
        void run() throws Exception;
    }

    static void refused(String name, String code, Call call) {
        try {
            call.run();
            check(name, false, "accepted");
        } catch (ZanAuthException error) {
            check(name, error.code().equals(code), error.code() + ": " + error.getMessage());
        } catch (Exception other) {
            check(name, false, other.toString());
        }
    }

    record Signer(String pem, Map<String, Object> jwk, PrivateKey key) {}

    static final List<String> ALGS = List.of("EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
    static final Map<String, Signer> signers = new LinkedHashMap<>();

    static String pem(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }

    static byte[] tail(byte[] bytes, int length) {
        return Arrays.copyOfRange(bytes, bytes.length - length, bytes.length);
    }

    static byte[] unsigned(java.math.BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[size];
        int take = Math.min(size, bytes.length);
        System.arraycopy(bytes, bytes.length - take, out, size - take, take);
        return out;
    }

    static Signer signer(String alg) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(switch (alg) {
            case "EdDSA" -> "Ed25519";
            case "ES256", "ES384" -> "EC";
            case "RS256" -> "RSA";
            default -> alg;
        });
        if (alg.startsWith("ES")) {
            generator.initialize(new ECGenParameterSpec(alg.equals("ES256") ? "secp256r1" : "secp384r1"));
        } else if (alg.equals("RS256")) {
            generator.initialize(2048);
        }
        KeyPair pair = generator.generateKeyPair();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kid", "kid-" + alg);
        if (pair.getPublic() instanceof RSAPublicKey rsa) {
            jwk.put("kty", "RSA");
            jwk.put("n", Base64Url.encode(unsigned(rsa.getModulus(), 256)));
            jwk.put("e", Base64Url.encode(rsa.getPublicExponent().toByteArray()));
        } else if (pair.getPublic() instanceof ECPublicKey ec) {
            int size = alg.equals("ES256") ? 32 : 48;
            jwk.put("kty", "EC");
            jwk.put("crv", alg.equals("ES256") ? "P-256" : "P-384");
            jwk.put("x", Base64Url.encode(unsigned(ec.getW().getAffineX(), size)));
            jwk.put("y", Base64Url.encode(unsigned(ec.getW().getAffineY(), size)));
        } else if (alg.equals("EdDSA")) {
            jwk.put("kty", "OKP");
            jwk.put("crv", "Ed25519");
            jwk.put("x", Base64Url.encode(tail(pair.getPublic().getEncoded(), 32)));
        } else {
            jwk.put("kty", "AKP");
            jwk.put("alg", alg);
            int length = alg.equals("ML-DSA-44") ? 1312 : alg.equals("ML-DSA-65") ? 1952 : 2592;
            jwk.put("pub", Base64Url.encode(tail(pair.getPublic().getEncoded(), length)));
        }
        String pem = pem(pair.getPrivate().getEncoded());
        return new Signer(pem, jwk, new PrivateKey(pem, alg));
    }

    // PrivateKey.sign and Builder.transport are not public; the tests reach them by reflection.
    static byte[] sign(PrivateKey key, byte[] data) {
        return (byte[]) hidden(PrivateKey.class, "sign", byte[].class, key, data);
    }

    static Client.Builder withTransport(Client.Builder builder, Transport transport) {
        return (Client.Builder) hidden(Client.Builder.class, "transport", Transport.class, builder, transport);
    }

    static Object hidden(Class<?> type, String name, Class<?> parameter, Object on, Object argument) {
        try {
            var method = type.getDeclaredMethod(name, parameter);
            method.setAccessible(true);
            return method.invoke(on, argument);
        } catch (java.lang.reflect.InvocationTargetException thrown) {
            if (thrown.getCause() instanceof RuntimeException cause) {
                throw cause;
            }
            throw new IllegalStateException(thrown.getCause());
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException(error);
        }
    }

    static String jwt(Map<String, Object> claims) {
        return jwt(claims, Map.of(), "EdDSA");
    }

    static String jwt(Map<String, Object> claims, Map<String, Object> header, String alg) {
        Map<String, Object> head = new LinkedHashMap<>(Map.of("alg", alg, "typ", "at+jwt", "kid", "kid-" + alg));
        head.putAll(header);
        head.values().removeIf(Objects::isNull);
        Map<String, Object> body = new LinkedHashMap<>(claims);
        body.values().removeIf(Objects::isNull);
        String input = Base64Url.encode(Json.write(head).getBytes(StandardCharsets.UTF_8)) + "."
            + Base64Url.encode(Json.write(body).getBytes(StandardCharsets.UTF_8));
        return input + "." + Base64Url.encode(sign(signers.get(alg).key(), input.getBytes(StandardCharsets.US_ASCII)));
    }

    /** Returns a copy of {@code base} with the given pairs applied; null values remove the claim. */
    static Map<String, Object> with(Map<String, Object> base, Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>(base);
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    static boolean same(Session a, Session b) {
        return Objects.equals(a.accessToken(), b.accessToken()) && a.accessTokenExpiresAt() == b.accessTokenExpiresAt()
            && Objects.equals(a.refreshToken(), b.refreshToken()) && Objects.equals(a.subject(), b.subject())
            && Objects.equals(a.issuer(), b.issuer()) && a.expiresAt() == b.expiresAt();
    }

    static String run(Path directory, Map<String, String> environment, String input, String... command) throws Exception {
        ProcessBuilder builder = new ProcessBuilder(command).directory(directory.toFile());
        builder.environment().putAll(environment);
        builder.redirectError(ProcessBuilder.Redirect.INHERIT);
        Process process = builder.start();
        process.getOutputStream().write(input.getBytes(StandardCharsets.UTF_8));
        process.getOutputStream().close();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        return process.waitFor() == 0 ? out : "";
    }

    public static void main(String[] args) throws Exception {
        for (String alg : ALGS) {
            signers.put(alg, signer(alg));
        }
        try (FakeIssuer fake = new FakeIssuer()) {
            checks(fake);
        }
        System.out.println(failures == 0 ? "ALL " + count + " CHECKS PASSED" : failures + " of " + count + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    /** broken-tokens.json, the list all seven SDKs refuse with the same codes. */
    @SuppressWarnings("unchecked")
    static void broken(Client client, Map<String, Object> claims) throws Exception {
        String access = jwt(claims);
        String identity = jwt(with(claims, "aud", "app", "nonce", "nonce"), Collections.singletonMap("typ", null), "EdDSA");
        List<byte[]> cookieKeys = List.of(new byte[32]);
        String list = Files.readString(Path.of("src/test/resources/broken-tokens.json"));
        for (Object one : (List<Object>) Json.parse(list)) {
            Map<String, Object> entry = (Map<String, Object>) one;
            String name = (String) entry.get("name");
            List<Object> codes = (List<Object>) entry.get("code");
            List<Object> idCodes = (List<Object>) entry.getOrDefault("id_code", codes);
            String token = filled(entry, access);
            AuthResult result = client.request.authenticate(Map.of("Authorization", "Bearer " + token)::get, "urn:api");
            check("broken, " + name + ": bearer", result instanceof SignedOut out && codes.contains(out.code()), result.toString());
            String got = "accepted";
            try {
                client.tokens.verifyIdToken(filled(entry, identity), "nonce");
            } catch (ZanAuthException error) {
                got = error.code();
            }
            check("broken, " + name + ": ID token", idCodes.contains(got), got);
            int half = token.length() / 2;
            for (String cookie : List.of("za_session", "za_pending")) {
                for (Map<String, String> jar : List.of(Map.of(cookie, token),
                    Map.of(cookie, token.substring(0, half), cookie + ".1", token.substring(half)))) {
                    refused("broken, " + name + ": " + cookie, "invalid_session", () -> {
                        if (cookie.equals("za_session")) {
                            client.session.open(jar, cookieKeys);
                        } else {
                            client.session.openPending(jar, cookieKeys);
                        }
                    });
                }
            }
        }
    }

    /** The same bytes, with a bit set in the last character that no byte takes. */
    static String anotherSpelling(String part) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        return part.substring(0, part.length() - 1) + alphabet.charAt(alphabet.indexOf(part.charAt(part.length() - 1)) ^ 1);
    }

    static String filled(Map<String, Object> entry, String source) {
        String[] real = source.split("\\.");
        String header = ((String) entry.getOrDefault("header", "")).replace("{alg}", "EdDSA");
        String encoded = Base64Url.encode(header.getBytes(StandardCharsets.UTF_8));
        String template = ((String) entry.get("token")).replace("{header}", encoded)
            .replace("{header!}", encoded.isEmpty() ? "" : anotherSpelling(encoded));
        return Pattern.compile("\\{A\\}|\\{([HPS])(-\\d+|~\\d+|8|!)?\\}").matcher(template).replaceAll(found -> {
            if (found.group().equals("{A}")) {
                return "a".repeat(20000);
            }
            String value = real["HPS".indexOf(found.group(1))];
            String cut = found.group(2);
            if (cut == null) {
                return value;
            }
            if (cut.equals("!")) {
                return anotherSpelling(value);
            }
            if (cut.startsWith("~")) {
                return value.substring(value.length() - Integer.parseInt(cut.substring(1)));
            }
            return cut.equals("8") ? value.substring(0, 8) : value.substring(0, value.length() + Integer.parseInt(cut));
        });
    }

    static void checks(FakeIssuer fake) throws Exception {
        String issuer = fake.issuer;
        fake.keys = new ArrayList<>(signers.values().stream().map(s -> (Object) s.jwk()).toList());
        AtomicLong now = new AtomicLong(System.currentTimeMillis() / 1000);
        Client client = Client.builder(issuer, "app").clientSecret("se cret+").clock(now::get).apiUrl(issuer).build();
        Map<String, Object> base = with(Map.of(), "iss", issuer, "aud", "urn:api", "sub", "being",
            "iat", now.get(), "exp", now.get() + 300);

        for (String alg : ALGS) {
            String token = jwt(base, Map.of(), alg);
            check("verify " + alg, client.tokens.verifyAccessToken(token, "urn:api").subject().equals("being"));
            String[] parts = token.split("\\.");
            byte[] bytes = Base64Url.decode(parts[2]);
            bytes[5] ^= 1;
            refused("tampered " + alg, "invalid_signature",
                () -> client.tokens.verifyAccessToken(parts[0] + "." + parts[1] + "." + Base64Url.encode(bytes), "urn:api"));
        }
        broken(client, base);
        check("one discovery and one JWKS read",
            fake.calls("/.well-known/openid-configuration").size() == 1 && fake.calls("/jwks").size() == 1);
        check("aud list", !client.tokens.verifyAccessToken(jwt(with(base, "aud", List.of("x", "urn:api"))), "urn:api").hasScope("a"));
        java.util.function.BiFunction<Map<String, Object>, Map<String, Object>, Call> access =
            (claims, header) -> () -> client.tokens.verifyAccessToken(jwt(with(base, flat(claims)), header, "EdDSA"), "urn:api");
        refused("malformed", "token_malformed", () -> client.tokens.verifyAccessToken("a.b", "urn:api"));
        refused("not objects", "token_malformed", () -> client.tokens.verifyAccessToken(
            Base64Url.encode("[1]".getBytes()) + "." + Base64Url.encode("{}".getBytes()) + ".AA", "urn:api"));
        refused("repeated claim", "token_malformed", () -> client.tokens.verifyAccessToken(
            Base64Url.encode("{\"alg\":\"EdDSA\",\"alg\":\"none\"}".getBytes()) + "." + Base64Url.encode("{}".getBytes()) + ".AA", "urn:api"));
        refused("empty audience", "invalid_config", () -> client.tokens.verifyAccessToken(jwt(base), ""));
        refused("none", "algorithm_not_allowed", () -> client.tokens.verifyAccessToken(
            Base64Url.encode("{\"alg\":\"none\",\"typ\":\"at+jwt\",\"kid\":\"k\"}".getBytes()) + "."
                + Base64Url.encode(Json.write(base).getBytes()) + ".AA", "urn:api"));
        refused("unlisted alg", "algorithm_not_allowed", access.apply(Map.of(), Map.of("alg", "HS256")));
        refused("crit", "invalid_token", access.apply(Map.of(), Map.of("crit", List.of("x-unknown"))));
        refused("empty crit", "invalid_token", access.apply(Map.of(), Map.of("crit", List.of())));
        refused("listed but unsupported", "unsupported_algorithm", access.apply(Map.of(), Map.of("alg", "PS512")));
        refused("typ", "invalid_token_type", access.apply(Map.of(), Map.of("typ", "JWT")));
        refused("iss", "invalid_issuer", access.apply(Map.of("iss", issuer + "/"), Map.of()));
        refused("aud", "invalid_audience", access.apply(Map.of("aud", "urn:other"), Map.of()));
        refused("expired", "token_expired", access.apply(Map.of("exp", now.get()), Map.of()));
        refused("nbf ahead", "token_not_yet_valid", access.apply(Map.of("nbf", now.get() + 31), Map.of()));
        refused("iat ahead", "token_not_yet_valid", access.apply(Map.of("iat", now.get() + 31), Map.of()));
        check("leeway", client.tokens.verifyAccessToken(jwt(with(base, "iat", now.get() + 30, "nbf", now.get() + 30)), "urn:api") != null);
        refused("no exp", "invalid_token", () -> client.tokens.verifyAccessToken(jwt(with(base, "exp", null)), "urn:api"));
        refused("float exp", "invalid_token", access.apply(Map.of("exp", now.get() + 0.5), Map.of()));
        refused("no sub", "invalid_token", () -> client.tokens.verifyAccessToken(jwt(with(base, "sub", null)), "urn:api"));
        refused("empty sub", "invalid_token", () -> client.tokens.verifyAccessToken(jwt(with(base, "sub", "")), "urn:api"));
        refused("no iat", "invalid_token", () -> client.tokens.verifyAccessToken(jwt(with(base, "iat", null)), "urn:api"));
        refused("no kid", "token_malformed", () -> client.tokens.verifyAccessToken(jwt(base, with(Map.of(), "kid", null), "EdDSA"), "urn:api"));
        refused("key of another alg", "invalid_key", access.apply(Map.of(), Map.of("kid", "kid-ES256")));

        // ID tokens.
        Map<String, Object> id = with(base, "aud", "app", "nonce", "n");
        for (Object[] one : new Object[][] {{"no sub", "sub", null}, {"empty sub", "sub", ""}, {"no iat", "iat", null}}) {
            refused("ID token: " + one[0], "invalid_token", () -> client.tokens.verifyIdToken(
                jwt(with(id, (String) one[1], one[2]), Map.of("typ", "JWT"), "EdDSA"), "n"));
        }
        Map<String, Object> jwtType = Map.of("typ", "JWT");
        check("id token", client.tokens.verifyIdToken(jwt(id, jwtType, "EdDSA"), "n").subject().equals("being"));
        refused("access token as id token", "invalid_token_type", () -> client.tokens.verifyIdToken(jwt(id), "n"));
        refused("nonce", "invalid_nonce", () -> client.tokens.verifyIdToken(jwt(id, jwtType, "EdDSA"), "m"));
        refused("azp", "invalid_audience", () -> client.tokens.verifyIdToken(
            jwt(with(id, "aud", List.of("app", "b"), "azp", "b"), jwtType, "EdDSA"), "n"));
        check("azp names us", client.tokens.verifyIdToken(
            jwt(with(id, "aud", List.of("app", "b"), "azp", "app"), jwtType, "EdDSA"), "n") != null);

        // The cache.
        int before = fake.calls("/jwks").size();
        refused("unknown kid", "unknown_key_id", access.apply(Map.of(), Map.of("kid", "new")));
        refused("unknown kid again", "unknown_key_id", access.apply(Map.of(), Map.of("kid", "new")));
        check("unknown kid: no second read within a minute", fake.calls("/jwks").size() == before);
        now.addAndGet(61);
        refused("unknown kid later", "unknown_key_id", access.apply(Map.of(), Map.of("kid", "new")));
        check("unknown kid: one read after a minute", fake.calls("/jwks").size() == before + 1);
        now.addAndGet(600);
        Map<String, Object> later = with(base, "iat", now.get(), "exp", now.get() + 3000);
        fake.broken.put("/jwks", 500);
        check("failed re-read serves the cached keys", client.tokens.verifyAccessToken(jwt(later), "urn:api") != null);
        check("it did try", fake.calls("/jwks").size() == before + 2);
        client.tokens.verifyAccessToken(jwt(later), "urn:api");
        check("and waits a minute", fake.calls("/jwks").size() == before + 2);
        fake.broken.clear();
        List<Object> all = fake.keys;
        fake.keys = all.stream().filter(k -> !((Map<?, ?>) k).get("kid").equals("kid-RS256")).toList();
        now.addAndGet(61);
        refused("a removed key stops being trusted", "unknown_key_id",
            () -> client.tokens.verifyAccessToken(jwt(later, Map.of(), "RS256"), "urn:api"));
        fake.keys = all;

        // The kept keys' end: 24 hours after the last good read, refused until the next good one.
        long beforeTheDay = now.get();
        Client old = Client.builder(issuer, "app").clientSecret("s").clock(now::get).build();
        now.addAndGet(61);
        Runnable fromOld = () -> old.tokens.verifyAccessToken(
            jwt(with(base, "iat", now.get(), "exp", now.get() + 300)), "urn:api");
        fromOld.run();
        fake.broken.put("/jwks", 500);
        fake.broken.put("/.well-known/openid-configuration", 500);
        now.addAndGet(86399);
        fromOld.run();
        check("and so does the kept discovery document", !old.account.url().isEmpty());
        now.addAndGet(1);
        refused("a day after the last good read", "oauth_error", fromOld::run);
        refused("the discovery document too", "oauth_error", () -> old.account.url());
        fake.broken.clear();
        now.addAndGet(61);
        fromOld.run();
        check("the next good read brings it back", !old.account.url().isEmpty());
        SignInStart started = old.signIn.start("https://app.example/callback",
            new SignInOptions().loginHint("hint-not-to-be-seen"));
        check("a printed sign-in start", !started.toString().contains("not-to-be-seen")
            && !started.toString().contains(started.pending().state())
            && !started.toString().contains(started.pending().nonce()), started.toString());
        refused("api over plain http elsewhere", "invalid_config",
            () -> Client.builder(issuer, "app").clientSecret("s").apiUrl("http://example.com").build());
        now.set(beforeTheDay);

        // Discovery refusals.
        java.util.function.Supplier<Client> fresh = () -> Client.builder(issuer, "app").clientSecret("s").clock(now::get).build();
        fake.discovery = Map.of("issuer", "https://other.example");
        refused("another issuer", "discovery_failed", () -> fresh.get().account.url());
        fake.discovery = Map.of("token_endpoint", "http://example.com/token");
        refused("plain-http endpoint", "discovery_failed", () -> fresh.get().account.url());
        fake.discovery = Map.of();
        fake.broken.put("/.well-known/openid-configuration", 503);
        Client down = fresh.get();
        refused("discovery down", "oauth_error", () -> down.account.url());
        int asked = fake.log.size();
        refused("discovery down, asked again at once", "oauth_error", () -> down.account.url());
        check("no second request within a minute", fake.log.size() == asked);
        fake.broken.clear();
        refused("http issuer", "invalid_config", () -> Client.builder("http://example.com", "app").build());
        refused("trailing slash", "invalid_config", () -> Client.builder("https://example.com/", "app").build());
        refused("no client id", "invalid_config", () -> Client.builder("https://example.com", "").build());

        // Transport: JDK client, plus Android's HttpURLConnection for methods it supports.
        for (Transport transport : List.of(Transport.platform(), new UrlConnectionTransport())) {
            String which = transport.getClass().getSimpleName() + ": ";
            Http http = new Http(Duration.ofSeconds(1), transport);
            check(which + "no redirect is followed", http.send("GET", issuer + "/redirect", Map.of(), null, 1 << 20).status() == 302);
            refused(which + "too large", "http_error", () -> http.send("GET", issuer + "/large", Map.of(), null, 1 << 20));
            long start = System.nanoTime();
            refused(which + "deadline over the whole answer", "network_error",
                () -> http.send("GET", issuer + "/slow", Map.of(), null, 1 << 20));
            check(which + "within the deadline", System.nanoTime() - start < 2_000_000_000L);
            refused(which + "unreachable", "network_error", () -> http.send("GET", "http://127.0.0.1:1/", Map.of(), null, 100));
            refused(which + "plain http elsewhere", "invalid_config", () -> http.send("GET", "http://example.com/", Map.of(), null, 100));
            Client over = withTransport(Client.builder(issuer, "app").clientSecret("s").clock(now::get), transport).build();
            fake.token = Map.of("access_token", "at", "expires_in", 300);
            check(which + "discovery and a grant", over.machine.token(List.of(), null).token().equals("at"));
        }
        check("user agent", fake.calls("/redirect").get(0).agent().equals("zanauth-java/" + Client.VERSION));

        // Client credentials grants: secret, private_key_jwt assertion, and machine cache.
        int tokens = fake.calls("/token").size();
        fake.token = Map.of("access_token", "at", "expires_in", 300, "token_type", "Bearer");
        AccessToken machine = client.machine.token(List.of("b", "a", "a"), "urn:api");
        client.machine.token(List.of("a", "b"), "urn:api");
        var sent = fake.calls("/token");
        check("machine token cached", sent.size() == tokens + 1 && machine.token().equals("at"));
        check("basic auth", sent.get(tokens).authorization().equals("Basic " + Base64.getEncoder().encodeToString("app:se+cret%2B".getBytes())));
        check("form", sent.get(tokens).body().equals("grant_type=client_credentials&scope=a+b&resource=urn%3Aapi"), sent.get(tokens).body());
        now.addAndGet(271);
        client.machine.token(List.of("a", "b"), "urn:api");
        check("machine token renewed near its end", fake.calls("/token").size() == tokens + 2);
        for (String alg : ALGS) {
            Client signed = Client.builder(issuer, "m-" + alg).privateKey(signers.get(alg).key()).clock(now::get).build();
            signed.machine.token(List.of(), null);
            var calls = fake.calls("/token");
            Map<String, String> form = form(calls.get(calls.size() - 1).body());
            String[] parts = form.get("client_assertion").split("\\.");
            Map<String, Object> claims = Json.object(new String(Base64Url.decode(parts[1]), StandardCharsets.UTF_8));
            check("assertion " + alg, Verify.signature(alg, signers.get(alg).jwk(), parts[0] + "." + parts[1], Base64Url.decode(parts[2]))
                && claims.get("aud").equals(issuer + "/token") && claims.get("sub").equals("m-" + alg)
                && (Long) claims.get("exp") - (Long) claims.get("iat") == 60 && form.get("client_id").equals("m-" + alg));
        }
        refused("wrong key for the alg", "invalid_key", () -> new PrivateKey(signers.get("ES256").pem(), "ES384"));
        refused("wrong ML-DSA level", "invalid_key", () -> new PrivateKey(signers.get("ML-DSA-44").pem(), "ML-DSA-65"));
        refused("not a key", "invalid_key", () -> new PrivateKey("nonsense", "EdDSA"));
        // Keys formatted by OpenSSL, matching what customers provide.
        for (String[] one : new String[][] {{"EdDSA", "ed25519"}, {"RS256", "RSA"}, {"ES256", "EC -pkeyopt ec_paramgen_curve:P-256"},
            {"ML-DSA-44", "ML-DSA-44"}, {"ML-DSA-65", "ML-DSA-65"}}) {
            String made = run(Path.of("."), Map.of(), "", ("openssl genpkey -algorithm " + one[1]).split(" "));
            if (made.isEmpty() && one[0].startsWith("ML-DSA")) {
                // OpenSSL added ML-DSA key generation in 3.5; skip this check on older versions.
                System.out.println("skipped: the openssl " + one[0] + " key (this openssl is older than 3.5)");
                continue;
            }
            try {
                sign(new PrivateKey(made, one[0]), new byte[] {1});
                check("openssl " + one[0] + " key", true);
            } catch (ZanAuthException error) {
                check("openssl " + one[0] + " key", false, error.getMessage());
            }
        }
        refused("public app, machine", "missing_credential", () -> Client.builder(issuer, "p").build().machine.token(List.of(), null));
        refused("public app, introspect", "missing_credential", () -> Client.builder(issuer, "p").build().tokens.introspect("k"));
        fake.tokenStatus = 400;
        fake.token = Map.of("error", "invalid_grant", "error_description", "Used already.");
        try {
            fresh.get().machine.token(List.of(), null);
            check("oauth error", false);
        } catch (ZanAuthException error) {
            check("oauth error", error.code().equals("oauth_error") && "invalid_grant".equals(error.oauthError()) && error.status() == 400);
        }
        fake.tokenStatus = 200;

        initiateLogin(fake);

        // Sign-in.
        SignInStart start = client.signIn.start("https://app.example/cb", new SignInOptions().extraParameter("x", "1"));
        Map<String, String> params = form(start.url().split("\\?", 2)[1]);
        PendingSignIn pending = start.pending();
        Map<String, String> forApi = form(client.signIn.start("https://app.example/cb", new SignInOptions().resource("urn:api")).url().split("\\?", 2)[1]);
        check("an API is asked for as its resource", "urn:api".equals(forApi.get("resource")) && !forApi.containsKey("audience"));
        check("authorize address", params.get("state").equals(pending.state()) && params.get("x").equals("1")
            && params.get("code_challenge_method").equals("S256") && params.get("nonce").equals(pending.nonce())
            && params.get("code_challenge").equals(Base64Url.encode(java.security.MessageDigest.getInstance("SHA-256")
                .digest(pending.codeVerifier().getBytes()))));
        Map<String, Object> good = with(Map.of(), "state", pending.state(), "iss", issuer, "code", "c");
        java.util.function.Function<Map<String, Object>, Call> finish =
            query -> () -> client.signIn.finish("https://app.example/cb?" + query(query), pending);
        refused("state", "invalid_state", finish.apply(with(good, "state", "x")));
        refused("callback iss", "invalid_issuer", finish.apply(with(good, "iss", "x")));
        refused("callback without iss", "invalid_issuer", finish.apply(with(Map.of(), "state", pending.state(), "code", "c")));
        refused("callback error", "invalid_callback", finish.apply(with(Map.of(), "error", "access_denied", "state", pending.state(), "iss", issuer)));
        refused("no code", "invalid_callback", finish.apply(with(Map.of(), "state", pending.state(), "iss", issuer)));
        refused("unreadable callback", "invalid_callback", () -> client.signIn.finish("https://app.example/cb?state=%zz", pending));
        refused("old pending", "pending_expired", () -> client.signIn.finish("https://a/?state=s", PendingSignIn.builder().state("s").nonce("n").codeVerifier("v").redirectUri("r").expiresAt(now.get()).build()));
        Map<String, Object> idNow = with(id, "nonce", pending.nonce(), "iat", now.get(), "exp", now.get() + 300);
        Map<String, Object> answer = with(Map.of(), "access_token", jwt(with(base, "iat", now.get(), "exp", now.get() + 300)),
            "expires_in", 300, "refresh_token", "r1", "id_token", jwt(idNow, jwtType, "EdDSA"), "scope", "openid", "za_session_exp", now.get() + 3600);
        fake.token = answer;
        Session session = (Session) client.signIn.finish("https://app.example/cb?" + query(good), pending);
        check("session holds sub, iss and the claims", "being".equals(session.subject()) && issuer.equals(session.issuer())
            && session.claims().subject().equals("being"));
        check("session", session.refreshToken().equals("r1") && session.expiresAt() == now.get() + 3600 && session.accessTokenExpiresAt() == now.get() + 300);
        client.signIn.finish("https://app.example/cb?" + query(good), pending, "203.0.113.7");
        String exchanged = fake.calls("/token").get(fake.calls("/token").size() - 1).body();
        check("finish sends the client IP", exchanged.contains("za_client_ip=203.0.113.7") && exchanged.contains("grant_type=authorization_code"));
        client.signIn.finish("https://app.example/cb?" + query(good), pending);
        check("finish without a client IP, no field", !fake.calls("/token").get(fake.calls("/token").size() - 1).body().contains("za_client_ip"));
        int exchanges = fake.calls("/token").size();
        refused("finish, bad client IP", "invalid_config", () -> client.signIn.finish("https://app.example/cb?" + query(good), pending, "example.com"));
        check("a bad client IP at finish sends nothing", fake.calls("/token").size() == exchanges);
        fake.token = with(answer, "id_token", null);
        refused("openid without id token", "invalid_token", finish.apply(good));
        fake.token = with(answer, "za_session_exp", null);
        refused("sign-in without za_session_exp", "invalid_token", finish.apply(good));
        fake.token = Map.of("access_token", "a2", "expires_in", 300, "refresh_token", "r2");
        Session again = client.session.refresh(session);
        check("refresh keeps the end, sub and iss", again.refreshToken().equals("r2") && again.expiresAt() == session.expiresAt()
            && again.subject().equals("being") && again.issuer().equals(issuer));
        fake.token = Map.of("access_token", "a2", "expires_in", 300, "za_session_exp", now.get() + 9000,
            "id_token", jwt(with(idNow, "sub", "other"), jwtType, "EdDSA"));
        refused("refresh of another person", "subject_mismatch", () -> client.session.refresh(session));
        fake.token = Map.of("access_token", "a2", "expires_in", 300, "id_token", jwt(idNow, jwtType, "EdDSA"));
        refused("refresh of a session with no subject", "subject_mismatch",
            () -> client.session.refresh(Session.builder().accessToken("a").accessTokenExpiresAt(1).refreshToken("r").expiresAt(now.get() + 900).build()));
        for (Map<String, Object> bad : List.of(Map.<String, Object>of("expires_in", 300), Map.<String, Object>of("access_token", "a"),
            Map.<String, Object>of("access_token", 7, "expires_in", 300), Map.<String, Object>of("access_token", "a", "expires_in", "300"))) {
            fake.token = bad;
            refused("sign-in, token answer " + bad, "invalid_token", finish.apply(good));
            refused("refresh, token answer " + bad, "invalid_token", () -> client.session.refresh(session));
        }
        check("sign-out sends client_id and no token", client.signOut.url(session).contains("client_id=app")
            && !client.signOut.url(session).contains("id_token_hint"));
        check("sign-out address", client.signOut.url(session, "https://app.example/")
            .contains("post_logout_redirect_uri=https%3A%2F%2Fapp.example%2F"));
        check("a confidential app keeps no ID token", session.idToken() == null);
        // A public app keeps the ID token for sign-out, replaces it at refresh, and never seals it.
        Client publicApp = Client.builder(issuer, "app").clock(now::get).apiUrl(issuer).build();
        SignInStart publicStart = publicApp.signIn.start("https://app.example/cb");
        String publicIdToken = jwt(with(id, "nonce", publicStart.pending().nonce(), "iat", now.get(), "exp", now.get() + 300), jwtType, "EdDSA");
        fake.token = with(answer, "id_token", publicIdToken);
        Session publicSession = (Session) publicApp.signIn.finish("https://app.example/cb?"
            + query(with(good, "state", publicStart.pending().state())), publicStart.pending());
        check("a public app keeps the ID token", publicIdToken.equals(publicSession.idToken()));
        Map<String, String> hinted = form(publicApp.signOut.url(publicSession, "https://app.example/").split("\\?", 2)[1]);
        check("sign-out sends it as id_token_hint", publicIdToken.equals(hinted.get("id_token_hint"))
            && "app".equals(hinted.get("client_id")) && "https://app.example/".equals(hinted.get("post_logout_redirect_uri")));
        String newerIdToken = jwt(with(id, "iat", now.get(), "exp", now.get() + 300, "jti", "newer"), jwtType, "EdDSA");
        fake.token = Map.of("access_token", "a3", "expires_in", 300, "id_token", newerIdToken);
        check("a refresh replaces it", newerIdToken.equals(publicApp.session.refresh(publicSession).idToken()));
        fake.token = Map.of("access_token", "a3", "expires_in", 300);
        check("a refresh without one keeps it", publicIdToken.equals(publicApp.session.refresh(publicSession).idToken()));
        List<byte[]> sealKeys = List.of(SessionClient.generateSessionKey());
        Session reopened = publicApp.session.open(publicApp.session.seal(publicSession, sealKeys).cookies(), sealKeys);
        check("the seal leaves it out", reopened.idToken() == null && "r1".equals(reopened.refreshToken()));
        check("and the sign-out then sends none", !publicApp.signOut.url(reopened).contains("id_token_hint"));
        check("another issuer's token is not sent", !publicApp.signOut.url(Session.builder().accessToken("a").accessTokenExpiresAt(1).refreshToken("r").subject("being").issuer("https://auth.other.test")
            .expiresAt(now.get() + 900).idToken(publicIdToken).build()).contains("id_token_hint"));
        check("account", client.account.url().equals(issuer + "/account"));
        String shown = session + " " + pending + " " + signers.get("EdDSA").key() + " " + machine;
        check("secrets stay out of toString", !shown.contains("r1") && !shown.contains(pending.codeVerifier()) && !shown.contains("token=at"), shown);

        // Cookies.
        List<byte[]> key = List.of(SessionClient.generateSessionKey());
        List<byte[]> other = List.of(SessionClient.generateSessionKey());
        Session kept = client.session.open(client.session.seal(session, key).cookies(), key);
        check("seal and open", same(kept, session) && kept.claims() == null);
        SealedCookies set = client.session.seal(session, key);
        String sealed = set.cookies().get("za_session");
        check("one cookie, the other cleared", set.cookies().keySet().equals(Set.of("za_session")) && set.clear().equals(List.of("za_session.1")));
        check("rotated key", same(client.session.open(sealed, List.of(other.get(0), key.get(0))), session));
        check("pending round trip", client.session.openPending(client.session.seal(pending, key).cookies(), key).equals(pending));
        refused("wrong key", "invalid_session", () -> client.session.open(sealed, other));
        refused("another cookie name", "invalid_session", () -> client.session.open(sealed, key, "za_pending"));
        refused("not base64url", "invalid_session", () -> client.session.open("***", key));
        refused("no cookie", "invalid_session", () -> client.session.open(Map.of(), key));
        refused("short key", "invalid_config", () -> client.session.open(sealed, List.of("short".getBytes())));
        refused("ended pending cookie", "pending_expired", () -> client.session.openPending(client.session.seal(
            PendingSignIn.builder().state("s").nonce("n").codeVerifier("v").redirectUri("r").expiresAt(now.get()).build(), key).cookies(), key));
        refused("ended cookie", "token_expired", () -> client.session.open(
            client.session.seal(Session.builder().accessToken("a").accessTokenExpiresAt(1).expiresAt(now.get()).build(), key).cookies(), key));
        java.util.function.Function<String, Session> sized = alg -> Session.builder()
            .accessToken(jwt(with(base, "iat", now.get(), "exp", now.get() + 300), Map.of(), alg)).accessTokenExpiresAt(now.get() + 300)
            .refreshToken("r".repeat(64)).subject("being").issuer(issuer).expiresAt(now.get() + 900).build();
        Session large = sized.apply("ML-DSA-44");
        SealedCookies two = client.session.seal(large, key);
        check("ML-DSA-44: two cookies", List.copyOf(two.cookies().keySet()).equals(List.of("za_session", "za_session.1")) && two.clear().isEmpty()
            && two.cookies().get("za_session").length() == 3800 && two.cookies().get("za_session.1").length() <= 3800);
        check("two cookies open", same(client.session.open(two.cookies(), key), large));
        String header = "za_session=" + two.cookies().get("za_session") + "; za_session.1=" + two.cookies().get("za_session.1");
        check("two cookies authenticate", client.request.authenticate(Map.of("Cookie", header)::get, "urn:api", key).isSignedIn());
        Map<String, String> stale = new HashMap<>(client.session.seal(session, key).cookies());
        stale.put("za_session.1", two.cookies().get("za_session.1"));
        check("a name.1 left over is ignored", same(client.session.open(stale, key), session));
        refused("the second cookie alone is missing", "invalid_session",
            () -> client.session.open(Map.of("za_session", two.cookies().get("za_session")), key));
        refused("too large for two cookies", "invalid_config", () -> client.session.seal(sized.apply("ML-DSA-87"), key));
        interop(client, session, two, large, key, now.get());

        // request.authenticate.
        String live = jwt(with(base, "iat", now.get(), "exp", now.get() + 300));
        check("authenticate bearer", client.request.authenticate(Map.of("Authorization", "bearer " + live)::get, "urn:api") instanceof SignedIn);
        String cookie = client.session.seal(Session.builder().accessToken(live).accessTokenExpiresAt(now.get() + 300).expiresAt(now.get() + 900).build(), key).cookies().get("za_session");
        check("authenticate by cookie", client.request.authenticate(Map.of("Cookie", "a=1; za_session=" + cookie)::get, "urn:api", key).isSignedIn());
        out(client, Map.of(), "missing_credential", null);
        out(client, Map.of("Authorization", "Basic eA=="), "invalid_token", null);
        out(client, Map.of("Cookie", "za_session=zz"), "invalid_session", key);
        fake.introspection = Map.of("active", true, "aud", "urn:api", "sub", "svc", "exp", now.get() + 60);
        check("static key", client.request.authenticate(Map.of("Authorization", "Bearer static-key")::get, "urn:api") instanceof SignedIn in
            && in.claims().subject().equals("svc"));
        fake.introspection = Map.of("active", true, "aud", "urn:other", "sub", "svc");
        out(client, Map.of("Authorization", "Bearer static-key"), "invalid_audience", null);
        fake.introspection = Map.of("active", false);
        out(client, Map.of("Authorization", "Bearer static-key"), "invalid_token", null);

        fake.introspection = Map.of("active", true, "sub", "svc", "client_id", "c", "scope", "a b", "exp", now.get() + 60);
        Introspection found = client.tokens.introspect("static-key");
        clientIps(fake, client, now.get());
        check("introspection fields", found.active() && "svc".equals(found.subject()) && "c".equals(found.clientId())
            && "a b".equals(found.scope()) && found.expiresAt() == now.get() + 60 && "svc".equals(found.raw().get("sub")));

        // api.
        ApiTransport api = new ApiTransport(issuer, () -> "machine", new Http(Duration.ofSeconds(5), Transport.platform()));
        check("create answers the new id", ((Map<?, ?>) api.request("POST", "/galaxies/made", Map.of(), null, null, false)).get("id").equals("42"));
        var made = fake.calls("/galaxies/made").get(0);
        check("bearer, key, empty object", made.authorization().equals("Bearer machine") && made.body().equals("{}")
            && UUID.fromString(made.key()).version() == 4);
        check("204", api.request("DELETE", "/galaxies/empty", null, null, "mine", false) == null && fake.calls("/galaxies/empty").get(0).key().equals("mine"));
        check("303", ((Map<?, ?>) api.request("GET", "/galaxies/see", null, null, null, false)).get("location").equals("https://elsewhere.example/thing")
            && fake.calls("/galaxies/see").get(0).key() == null);
        check("307 on ZanAuth is followed", ((Map<?, ?>) api.request("GET", "/galaxies/moved", null, null, null, false)).get("path").equals("/galaxies/there"));
        refused("307 elsewhere is not", "http_error", () -> api.request("GET", "/galaxies/away", null, null, null, false));
        try {
            api.request("PATCH", "/galaxies/refused-input", Map.of("client_secret", "a-secret-nobody-repeats"), null, null, false);
            check("a refused input", false);
        } catch (ZanAuthException error) {
            check("a refused input names each field", error.getMessage().equals(FakeIssuer.refusedInput().get("message"))
                && !error.getMessage().contains("a-secret-nobody-repeats"), error.getMessage());
        }
        try {
            api.request("PATCH", "/galaxies/refused", Map.of("a", 1), null, null, false);
            check("problem", false);
        } catch (ZanAuthException error) {
            check("problem", error.status() == 422 && error.getMessage().equals("The name is taken.")
                && ((Map<?, ?>) error.problem()).get("errors").equals(List.of("name")));
        }
        List<Object> rows = new ArrayList<>();
        api.pages("/galaxies/search", null, null).forEach(rows::add);
        check("pages", rows.equals(List.of("row1", "row2", "row3")), rows.toString());
        check("a search has no idempotency key", fake.calls("/galaxies/search").get(0).key() == null);
        refused("dot segment", "invalid_config", () -> client.api.galaxies.team.get("..", "x"));
        Client keyed = Client.builder(issuer, "app").clientSecret("s").apiUrl(issuer).apiToken(() -> "static").clock(now::get).build();
        keyed.api.galaxies.team.get("g/1", "b 2");
        var last = fake.log.get(fake.log.size() - 1);
        check("generated path", last.path().equals("/galaxies/g%2F1/team/b%202"), last.path());

        accountChecks(fake, keyed);
    }

    /** Verifies cookie interoperability with the other SDKs whose runtimes are installed locally. */
    /** Third-party initiated login. Uses its own client so discovery fetches can be counted. */
    static void initiateLogin(FakeIssuer fake) throws Exception {
        String issuer = fake.issuer;
        Client client = Client.builder(issuer, "app").build();
        Map<String, Client> clients = Map.of(issuer, client);
        java.util.function.Function<String, Client> mapped = clients::get;
        java.util.function.Function<String, Client> sloppy = asked -> client; // even a lookup that answers anything
        String redirect = "https://app.example/cb";
        int reads = fake.calls("/.well-known/openid-configuration").size();
        for (String iss : new String[] {null, "", "/", issuer + "//", issuer + "/x", issuer.toUpperCase(Locale.ROOT),
            issuer.substring(0, issuer.length() - 1), "__proto__"}) {
            for (var lookup : List.of(mapped, sloppy)) {
                refused("initiate login from " + iss, "unknown_issuer",
                    () -> SignInClient.startFromInitiateLogin(iss, "a", lookup, redirect));
            }
        }
        check("an unknown issuer is not asked anything", fake.calls("/.well-known/openid-configuration").size() == reads);
        for (String name : new String[] {"response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource"}) {
            SignInOptions own = new SignInOptions().extraParameter(name, "mine");
            Map<String, Call> paths = Map.of(
                "start", () -> client.signIn.start(redirect, own),
                "initiate login", () -> SignInClient.startFromInitiateLogin(issuer, null, mapped, redirect, own));
            paths.forEach((path, call) -> {
                String refusal = null;
                try {
                    call.run();
                } catch (ZanAuthException error) {
                    refusal = error.code().equals("invalid_config") ? error.getMessage() : error.code();
                } catch (Exception other) {
                    refusal = other.toString();
                }
                check(path + " refuses an extra " + name, refusal != null && refusal.contains("'" + name + "'"), String.valueOf(refusal));
            });
        }
        SignInOptions options = new SignInOptions().scopes("openid");
        for (String iss : List.of(issuer, issuer + "/")) {
            SignInStart begun = SignInClient.startFromInitiateLogin(iss, "a@b.test", mapped, redirect, options);
            Map<String, String> asked = form(begun.url().split("\\?", 2)[1]);
            check("initiate login from " + iss, asked.get("login_hint").equals("a@b.test") && asked.get("scope").equals("openid")
                && asked.get("state").equals(begun.pending().state()) && asked.get("nonce").equals(begun.pending().nonce())
                && asked.get("code_challenge_method").equals("S256"));
        }
        // Options may be reused across requests; one user's login_hint must not leak into another.
        check("the caller's options are unchanged",
            !SignInClient.startFromInitiateLogin(issuer, null, mapped, redirect, options).url().contains("login_hint"));
        SignInOptions invited = new SignInOptions().inviteKey("inv-1").extraParameter("za_invite_key", "extra");
        for (String hint : new String[] {"a@b.test", null}) {
            Map<String, String> asked = form(SignInClient.startFromInitiateLogin(issuer, hint, mapped, redirect, invited).url().split("\\?", 2)[1]);
            check("initiate login passes the invite on, hint " + (hint != null) + ", before an extra one", asked.get("za_invite_key").equals("inv-1"));
        }
        SignInOptions empty = new SignInOptions().inviteKey("").extraParameter("za_invite_key", "extra");
        check("an empty invite key leaves an extra one",
            form(SignInClient.startFromInitiateLogin(issuer, null, mapped, redirect, empty).url().split("\\?", 2)[1]).get("za_invite_key").equals("extra"));
        for (String none : new String[] {null, ""}) {
            check("no invite key, none sent",
                !SignInClient.startFromInitiateLogin(issuer, null, mapped, redirect, new SignInOptions().inviteKey(none)).url().contains("za_invite_key"));
        }
        SignInClient.startFromInitiateLogin(issuer, "a", Map.of(issuer + "/", client)::get, redirect);
    }

    static void accountChecks(FakeIssuer fake, Client keyed) {
        // Account endpoints use the account token, never the organization API key.
        var account = keyed.account;
        account.url();
        int start = fake.log.size();
        account.get("person");
        account.credentials.create("person", Map.of("kind", "client_secret", "name", "x"));
        account.credentials.listPage("person", null);
        check("account list", !account.credentials.list("person").iterator().hasNext());
        account.credentials.delete("person", "c/1");
        account.roleInvites.accept("person", "r");
        account.roleInvites.decline("person", "r");
        account.deleteSatellite("person", "s");
        List<String> below = fake.log.subList(start, fake.log.size()).stream()
            .map(one -> one.method() + " " + one.path() + " " + one.authorization() + " " + (one.key() != null))
            .toList();
        check("account calls", below.equals(List.of(
            "GET /account Bearer person false",
            "POST /account/credentials Bearer person true",
            "POST /account/credentials/search Bearer person false",
            "POST /account/credentials/search Bearer person false",
            "DELETE /account/credentials/c%2F1 Bearer person true",
            "POST /account/role_invites/r/accept Bearer person true",
            "POST /account/role_invites/r/decline Bearer person true",
            "DELETE /account/satellites/s Bearer person true")), below.toString());
        int mark = fake.log.size();
        check("userinfo answers the claims", account.userinfo("access").get("path").equals("/userinfo"));
        var userinfo = fake.log.get(mark);
        check("userinfo sends the access token", userinfo.path().equals("/userinfo") && userinfo.authorization().equals("Bearer access"));
        refused("account call without a token", "missing_credential", () -> account.get(""));
        refused("userinfo without a token", "missing_credential", () -> account.userinfo(null));
        check("nothing sent without a token", fake.log.size() == mark + 1);
    }

    static void interop(Client client, Session session, SealedCookies two, Session large, List<byte[]> key, long now) throws Exception {
        Map<String, Object> fixture = Json.object(Files.readString(Path.of("testdata/js-session.json")));
        Map<String, String> cookies = new LinkedHashMap<>();
        Json.asObject(fixture.get("cookies")).forEach((name, value) -> cookies.put(name, (String) value));
        Session theirs = client.session.open(cookies, List.of(Base64.getDecoder().decode((String) fixture.get("key"))));
        check("JavaScript's two cookies open", cookies.size() == 2 && theirs.accessToken().equals("a".repeat(4000))
            && theirs.refreshToken().equals("rt <&>") && theirs.subject().equals("user-1")
            && theirs.issuer().equals("https://auth.example.test") && theirs.expiresAt() == 4_100_000_000L);

        // Cross-SDK round trip runs only when the JavaScript SDK is built alongside this one.
        Path root = Path.of("..").toRealPath();
        Path built = root.resolve("javascript/dist/session.js");
        if (!Files.exists(built)) {
            System.out.println("skipped: the round trip through the JavaScript SDK (it is not built next to this one)");
            return;
        }
        String input = Json.write(Map.of("key", Base64.getEncoder().encodeToString(key.get(0)), "cookies", two.cookies()));
        String script = """
            import { openCookie, sealCookie } from "%s";
            let text = ""; for await (const chunk of process.stdin) text += chunk;
            const given = JSON.parse(text);
            const key = new Uint8Array(Buffer.from(given.key, "base64"));
            const opened = await openCookie(given.cookies, key, "za_session");
            const sealed = await sealCookie(opened, key, "za_session");
            process.stdout.write(JSON.stringify(sealed.cookies));
            """.formatted(root.resolve("javascript/dist/session.js").toUri());
        String answered = run(root, Map.of(), input, "node", "--input-type=module", "-e", script);
        Map<String, Object> back = answered.isEmpty() ? null : Json.object(answered);
        check("JavaScript opens Java's two cookies", back != null);
        if (back != null) {
            Map<String, String> returned = new LinkedHashMap<>();
            back.forEach((name, value) -> returned.put(name, (String) value));
            check("and Java opens what JavaScript sealed again", same(client.session.open(returned, key), large));
        }
    }

    static void clientIps(FakeIssuer fake, Client client, long now) throws Exception {
        Map<String, String> named = Map.of("Authorization", "Bearer static-key");
        java.util.function.Function<String, String> last = path -> fake.calls(path).get(fake.calls(path).size() - 1).body();
        for (String ip : List.of("203.0.113.7", "2001:db8::7", "::ffff:203.0.113.7")) {
            String field = "za_client_ip=" + java.net.URLEncoder.encode(ip, StandardCharsets.UTF_8);
            client.tokens.introspect("static-key", ip);
            check("introspect sends " + ip, last.apply("/introspect").contains(field) && last.apply("/introspect").contains("token=static-key"));
            client.request.authenticate(named::get, "urn:api", null, SessionClient.SESSION_COOKIE, ip);
            check("authenticate sends " + ip, last.apply("/introspect").contains(field));
        }
        client.tokens.introspect("static-key", null);
        check("no client IP, no field", !last.apply("/introspect").contains("za_client_ip"));
        Session held = Session.builder().accessToken("a").accessTokenExpiresAt(1).refreshToken("r").expiresAt(now + 900).build();
        int sent = fake.calls("/introspect").size() + fake.calls("/token").size();
        for (String ip : List.of("", "example.com", "192.0.2.0/24", "1", "010.0.0.1", "256.1.1.1", "[::1]", "fe80::1%eth0", "1.2.3.4, 5.6.7.8", "1.2.3.4\n", "::g", "1:2")) {
            refused("introspect, client IP " + ip, "invalid_config", () -> client.tokens.introspect("static-key", ip));
            refused("refresh, client IP " + ip, "invalid_config", () -> client.session.refresh(held, ip));
            check("authenticate, client IP " + ip, client.request.authenticate(named::get, "urn:api", null, SessionClient.SESSION_COOKIE, ip)
                instanceof SignedOut out && out.code().equals("invalid_config"));
        }
        check("a bad client IP sends nothing", fake.calls("/introspect").size() + fake.calls("/token").size() == sent);
        var kept = fake.token;
        fake.token = Map.of("access_token", "a2", "expires_in", 300, "za_session_exp", now + 900);
        client.session.refresh(held, "203.0.113.7");
        check("refresh sends the client IP", last.apply("/token").contains("za_client_ip=203.0.113.7") && last.apply("/token").contains("refresh_token=r"));
        client.session.refresh(held);
        check("refresh without a client IP, no field", !last.apply("/token").contains("za_client_ip"));
        fake.token = kept;
    }

    static void out(Client client, Map<String, String> headers, String code, List<byte[]> keys) {
        AuthResult result = client.request.authenticate(headers::get, "urn:api", keys);
        check("signed out: " + code, result instanceof SignedOut out && out.code().equals(code), result.toString());
    }

    static Object[] flat(Map<String, Object> map) {
        return map.entrySet().stream().flatMap(e -> java.util.stream.Stream.of(e.getKey(), e.getValue())).toArray();
    }

    static String query(Map<String, Object> pairs) {
        Map<String, String> text = new LinkedHashMap<>();
        pairs.forEach((name, value) -> text.put(name, (String) value));
        return Http.form(text);
    }

    static Map<String, String> form(String encoded) throws Exception {
        Map<String, String> found = new LinkedHashMap<>();
        for (String pair : encoded.split("&")) {
            String[] parts = pair.split("=", 2);
            found.put(java.net.URLDecoder.decode(parts[0], "UTF-8"), java.net.URLDecoder.decode(parts[1], "UTF-8"));
        }
        return found;
    }
}

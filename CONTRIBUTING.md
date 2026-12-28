# Contributing

Thank you for your interest in contributing. Bug reports, questions, and pull requests are welcome.

## Build and test

Building the SDK requires only JDK 17 or later. Running the full test suite requires JDK 24 or later (to sign ML-DSA tokens) and `openssl` on your PATH. No external dependencies are downloaded.

```sh
./build.sh    # builds build/zanauth.jar targeting Java 17, with warnings treated as errors
./test.sh     # builds and runs the full suite against a local mock issuer
mvn install   # installs the JAR into your local Maven repository (requires Maven 3.9+)
```

## Before you open a pull request

- Run both scripts above.
- Keep the public names aligned with ZanAuth's other SDKs (`signIn`, `session`, `signOut`, `tokens`, `request`, `machine`, `account`, and `api`). A name that diverges in one language is treated as a bug.
- `src/main/java/com/zanauth/api/Api.java` is generated from ZanAuth's API description. Don't edit it by hand; open an issue describing what needs to change.
- Include a test in `src/test/java/Offline.java` for any change in behavior.
- Use only standard JDK classes in `src/main`; the JAR has no third-party dependencies.

By contributing, you agree that your contribution will be licensed under the Apache License 2.0, matching the rest of the project.

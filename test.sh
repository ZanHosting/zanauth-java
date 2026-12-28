#!/bin/sh
# Builds the SDK and runs every check that needs no ZanAuth.
set -eu
cd "$(dirname "$0")"
./build.sh
javac --release 17 -cp build/zanauth.jar -d build/examples examples/*.java
javac -cp build/zanauth.jar -d build/test src/test/java/FakeIssuer.java src/test/java/Offline.java
java -cp build/zanauth.jar:build/test Offline

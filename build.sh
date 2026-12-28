#!/bin/sh
# Builds build/zanauth.jar. --release 17 keeps it usable from Android 13 and Kotlin;
# ML-DSA is asked for by name, so it works where the Java running it has it (24+).
set -eu
cd "$(dirname "$0")"
rm -rf build
javac --release 17 -Xlint:all -Werror -d build/classes $(find src/main/java -name '*.java')
echo 'Automatic-Module-Name: com.zanauth' > build/manifest
jar --create --file build/zanauth.jar --manifest build/manifest -C build/classes .

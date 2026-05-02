#!/bin/zsh
set -euo pipefail

ROOT_DIR="${0:A:h}"
MAVEN_HOME="/Users/imrankhan/.maven/maven-3.9.15(1)"
MVN="$MAVEN_HOME/bin/mvn"

echo "[*] Building DPI Engine (Java 21) with Maven..."

# Verify Maven installation
if [ ! -x "$MVN" ]; then
    echo "[!] Maven not found at $MAVEN_HOME"
    exit 1
fi

echo "[✓] Using Maven: $($MVN -version | head -1)"

# Clean and build with Maven
cd "$ROOT_DIR"
echo "[*] Running: mvn clean package..."
"$MVN" clean package -DskipTests || {
    echo "[!] Maven build failed."
    exit 1
}

echo "[✓] Build successful. JAR created at target/dpi-engine.jar"
echo "[*] Run with: java -jar $ROOT_DIR/target/dpi-engine.jar"
echo "[*] Or compile-only: $MVN clean compile"

#!/usr/bin/env bash
# Build the Android debug APK without Gradle. Intended to run inside the
# clients/android/Dockerfile image from the repository root:
#
#   docker run --rm -v "$PWD:/src" -w /src vibe-vpn-android \
#       bash clients/android/build-apk.sh
#
# Output: clients/android/build/vibe-vpn-debug.apk
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.2.12479018}"
export PATH="/usr/local/go/bin:/go/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
APP="$ROOT/clients/android/app"
OUT="$ROOT/clients/android/build"
ANDROID_JAR="$ANDROID_HOME/platforms/android-35/android.jar"
ZXING_JAR="$APP/libs/core-3.5.3.jar"
BUILD_TOOLS="$ANDROID_HOME/build-tools/35.0.0"
D8="$BUILD_TOOLS/d8"
AAPT2="$BUILD_TOOLS/aapt2"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"

rm -rf "$OUT/aar" "$OUT/classes" "$OUT/gen" "$OUT/dex" "$OUT/lib" "$OUT/base.apk" "$OUT/unsigned.apk" "$OUT/aligned.apk"
mkdir -p "$OUT/aar" "$OUT/classes" "$OUT/gen" "$OUT/dex" "$OUT/lib"

cd "$ROOT"

# 1. Go session bridge -> AAR (arm64-v8a for phones, x86_64 for the emulator).
# Android 15/16 devices with 16 KB pages (e.g. Honor Magic 8 Pro) reject
# 4 KB-aligned native libraries; request 16 KB ELF segment alignment from the
# NDK linker for both ABIs.
echo "== gomobile bind =="
gomobile bind -target=android/arm64,android/amd64 -androidapi 26 -javapkg=com.vibevpn \
    -ldflags "-extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384'" \
    -o "$OUT/vibe.aar" ./clients/android/mobile
unzip -q -o "$OUT/vibe.aar" -d "$OUT/aar"

# 2. Compile and link Android resources + manifest.
echo "== aapt2 =="
"$AAPT2" compile --dir "$APP/res" -o "$OUT/res.zip"
"$AAPT2" link \
    -o "$OUT/base.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$APP/AndroidManifest.xml" \
    --java "$OUT/gen" \
    --min-sdk-version 26 \
    --target-sdk-version 35 \
    "$OUT/res.zip"

# 3. Compile the small Java UI/service against android.jar and the AAR classes.
echo "== javac =="
find "$APP/src" "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options \
    -bootclasspath "$ANDROID_JAR" \
    -classpath "$OUT/aar/classes.jar:$ZXING_JAR" \
    -d "$OUT/classes" \
    @"$OUT/sources.txt"

# 4. Dex app classes + generated gomobile classes + ZXing together.
echo "== d8 =="
find "$OUT/classes" -name '*.class' > "$OUT/classes.txt"
"$D8" --release --min-api 26 --lib "$ANDROID_JAR" --output "$OUT/dex" \
    @"$OUT/classes.txt" "$OUT/aar/classes.jar" "$ZXING_JAR"

# 5. Package dex + native libraries into the APK.
cp "$OUT/base.apk" "$OUT/unsigned.apk"
(cd "$OUT/dex" && zip -q -u "$OUT/unsigned.apk" classes.dex)
cp -r "$OUT/aar/jni/." "$OUT/lib/"
# Native libraries are stored uncompressed for extractNativeLibs=false and
# aligned to 16 KB pages below, matching Android 15/16's 16 KB page devices.
(cd "$OUT" && zip -0 -q -r "$OUT/unsigned.apk" lib)

"$ZIPALIGN" -f -P 16 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
"$ZIPALIGN" -c -P 16 4 "$OUT/aligned.apk"

if [ ! -f "$OUT/debug.keystore" ]; then
    keytool -genkeypair -keystore "$OUT/debug.keystore" -storepass android -alias androiddebugkey \
        -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
"$APKSIGNER" sign --ks "$OUT/debug.keystore" --ks-pass pass:android --key-pass pass:android \
    --out "$OUT/vibe-vpn-debug.apk" "$OUT/aligned.apk"
"$APKSIGNER" verify --verbose "$OUT/vibe-vpn-debug.apk" | head -5
echo "APK: $OUT/vibe-vpn-debug.apk"

#!/usr/bin/env bash
# End-to-end Android test inside the Docker image:
#   1. build the headless x86_64 emulator image, boot it with KVM;
#   2. build vibe-vpn and run a real UDP server on 0.0.0.0:4433 inside the
#      same container (emulator sees the container via 10.0.2.2);
#   3. install clients/android/build/vibe-vpn-debug.apk, push the generated
#      client config, start the VpnService and verify the tunnel with adb.
#
# Run via clients/android/run-docker-test.sh (needs /dev/kvm and /dev/net/tun).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.2.12479018}"
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Djava.net.preferIPv4Stack=true}"
export PATH="/usr/local/go/bin:/go/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
cd "$ROOT"
LOG=/tmp/vibe-android-test.log
exec > >(tee "$LOG") 2>&1

say() { echo "== $* =="; }
fail() { echo "FAILED: $*"; exit 1; }

APK="$ROOT/clients/android/build/vibe-vpn-debug.apk"
[ -f "$APK" ] || fail "APK not built: run clients/android/build-apk.sh first"

say "build vibe-vpn CLI"
go build -buildvcs=false -o /tmp/vibe-vpn ./cmd/vpn

say "generate server + client configs"
rm -rf /tmp/srv /tmp/cli
/tmp/vibe-vpn setup server -out /tmp/srv -domain 10.0.2.2 \
    -tls-listen 0.0.0.0:8443 -listen 0.0.0.0:4433 \
    -subnet 10.77.0.0/24 -interface vpn0 -mode game
/tmp/vibe-vpn setup client -out /tmp/cli -server 10.0.2.2:4433 -peer /tmp/srv \
    -udp-server 10.0.2.2:4433 -mode game
# The Android YAML intentionally carries no TLS section: the test uses the
# UDP carrier and the emulator does not have /tmp/srv/server.crt. Reuse the
# generated keypair values.
PRIV=$(awk '/private_key:/{print $2; exit}' /tmp/cli/client.yaml)
SPUB=$(tr -d '\r\n' < /tmp/srv/server.pub)
cat > /tmp/cli/android-client.yaml <<EOF
client:
  server: 10.0.2.2:4433
  transport: udp
  udp_server: 10.0.2.2:4433
  private_key: ${PRIV}
  server_public_key: ${SPUB}
  client_ip: 10.77.0.7
  mtu: 1280
  keepalive_interval: 2
  session_timeout: 30
  setup_routing: false
  setup_dns: false
  shaping:
    padding: none
EOF
echo "--- client config (key redacted) ---"
sed -E 's/(private_key: ).*/\1<redacted>/' /tmp/cli/android-client.yaml

say "start server"
/tmp/vibe-vpn server --config /tmp/srv/server.yaml -no-nat > /tmp/vibe-server.log 2>&1 &
SERVER_PID=$!
cleanup() {
    adb emu kill >/dev/null 2>&1 || true
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    rm -f /tmp/srv/server.sock /tmp/srv/private.key /tmp/cli/private.key 2>/dev/null || true
}
trap cleanup EXIT
for i in $(seq 1 30); do
    grep -q "udp listening" /tmp/vibe-server.log 2>/dev/null && break
    sleep 0.5
done
if ! grep -q "udp listening" /tmp/vibe-server.log; then
    cat /tmp/vibe-server.log
    fail "server did not start"
fi
grep -E "udp listening|tun interface|gateway" /tmp/vibe-server.log || true

say "boot emulator"
export ANDROID_AVD_HOME=/root/.android/avd
echo no | avdmanager create avd -n vibe -k "system-images;android-30;default;x86_64" --force >/dev/null 2>&1 || true
adb start-server >/dev/null 2>&1
emulator -avd vibe -no-window -no-audio -no-boot-anim -no-snapshot \
    -gpu swiftshader_indirect -memory 2048 -cores 2 -accel on \
    > /tmp/emulator.log 2>&1 &
DEVICE_READY=0
for i in $(seq 1 90); do
    if ! pgrep -f "emulator.*-avd vibe" >/dev/null && ! pgrep -f "qemu-system.*-avd vibe" >/dev/null; then
        echo "--- emulator.log ---"
        tail -60 /tmp/emulator.log
        fail "emulator exited before adb saw it"
    fi
    if adb devices 2>/dev/null | grep -q "emulator-.*device"; then
        DEVICE_READY=1
        break
    fi
    sleep 2
done
if [ "$DEVICE_READY" != "1" ]; then
    echo "--- emulator.log ---"
    tail -60 /tmp/emulator.log
    fail "adb never saw the emulator"
fi
BOOTED=0
for i in $(seq 1 180); do
    if [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
        BOOTED=1
        break
    fi
    if ! pgrep -f "emulator.*-avd vibe" >/dev/null; then
        echo "--- emulator.log ---"
        tail -60 /tmp/emulator.log
        fail "emulator exited before boot"
    fi
    sleep 2
done
if [ "$BOOTED" != "1" ]; then
    echo "--- emulator.log ---"
    tail -60 /tmp/emulator.log
    fail "emulator did not finish booting"
fi
echo "booted: $(adb shell getprop ro.build.version.release | tr -d '\r') (api $(adb shell getprop ro.build.version.sdk | tr -d '\r'))"

say "install APK"
adb install -r "$APK" | tail -2

say "push client config into app storage"
adb shell am force-stop com.vibevpn.android || true
adb shell "run-as com.vibevpn.android sh -c 'mkdir -p files && cat > files/client.yaml'" < /tmp/cli/android-client.yaml
adb shell pm grant com.vibevpn.android android.permission.POST_NOTIFICATIONS || true
adb shell "run-as com.vibevpn.android head -c 40 files/client.yaml"; echo

say "allow VPN consent (appops) and autostart"
adb shell appops set com.vibevpn.android ACTIVATE_VPN allow || true
adb shell cmd appops set com.vibevpn.android ACTIVATE_VPN allow || true
adb logcat -c
adb shell am start -n com.vibevpn.android/.MainActivity --ez autostart true

CONNECTED=0
for i in $(seq 1 60); do
    if adb logcat -d -s VibeVpn:I | grep -q '"connected":true'; then
        CONNECTED=1
        break
    fi
    sleep 1
done
if [ "$CONNECTED" != "1" ]; then
    echo "--- app logcat ---"
    adb logcat -d -s VibeVpn:* | tail -60
    echo "--- server log ---"
    cat /tmp/vibe-server.log
    fail "app did not connect"
fi
echo "--- app status ---"
adb logcat -d -s VibeVpn:I | grep '"connected":true' | tail -1

say "server sees the session"
ls -l /tmp/srv/server.sock || true
for i in 1 2 3 4 5; do
    /tmp/vibe-vpn status --config /tmp/srv/server.yaml && break
    sleep 1
done
echo

say "ping tunnel gateway through VpnService"
PING_OUT=$(adb shell ping -c 3 -W 3 10.77.0.1 2>&1 || true)
echo "$PING_OUT"
echo "$PING_OUT" | grep -q "0% packet loss" || fail "ping through tunnel lost packets"
if ! adb logcat -d -s VibeVpn:I | grep '"connected":true' | tail -1 | grep -q '"ip":"10.77.0.7"'; then
    fail "preferred client_ip 10.77.0.7 was not honored by the server"
fi

say "app status after ping"
adb logcat -d -s VibeVpn:I | grep 'status ' | tail -2

say "screenshot and graceful stop"
adb exec-out screencap -p > "$ROOT/clients/android/build/emulator-screen.png" || true
adb logcat -d -s VibeVpn:I | grep 'status ' | tail -2
adb shell am start -n com.vibevpn.android/.MainActivity --ez stop true >/dev/null
STOPPED=0
for i in $(seq 1 10); do
    if /tmp/vibe-vpn status --config /tmp/srv/server.yaml 2>/dev/null | grep -q "sessions=0"; then
        STOPPED=1
        break
    fi
    sleep 1
done
if [ "$STOPPED" = "1" ]; then
    echo "graceful stop: server sessions=0"
else
    echo "WARNING: server session did not drop after stop"
fi
adb shell am force-stop com.vibevpn.android || true
adb logcat -d -s VibeVpn:* | tail -8
echo "OK: Android VpnService tunnel verified in Docker"

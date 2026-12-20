#!/usr/bin/env bash
# Host-side wrapper: build the Android APK and run the emulator end-to-end test
# in Docker. This script is meant to run from WSL/Linux with Docker access.
#
#   WSL:    wsl -d Ubuntu-24.04 -- bash /mnt/e/pet/vibe-vpn/clients/android/run-docker-test.sh
#   Linux:  bash clients/android/run-docker-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${VIBE_ANDROID_IMAGE:-vibe-vpn-android}"
GO_MOD_VOLUME="${VIBE_GO_MOD_VOLUME:-vibe-go-mod}"

docker volume create "$GO_MOD_VOLUME" >/dev/null
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "== building $IMAGE =="
    (cd "$ROOT" && docker build -t "$IMAGE" clients/android)
fi

echo "== building APK =="
docker run --rm \
    -v "$ROOT:/src" -w /src \
    -v "$GO_MOD_VOLUME:/go/pkg/mod" \
    "$IMAGE" bash clients/android/build-apk.sh

echo "== running emulator test =="
docker run --rm \
    --device /dev/kvm \
    --device /dev/net/tun \
    --privileged \
    --shm-size=2g \
    -v "$ROOT:/src" -w /src \
    -v "$GO_MOD_VOLUME:/go/pkg/mod" \
    "$IMAGE" bash clients/android/test-in-docker.sh

# Build and emulator image for the Android client.
#
# Build (run from the repository root, on a host with /dev/kvm available):
#   docker build -t vibe-vpn-android clients/android
# If Docker traffic stalls on a host whose tunnel MTU is below 1500, clamp
# TCP MSS on the host first (see clients/android/README.md).
#
# The image carries Go 1.26 + gomobile, the Android SDK/NDK (build tools for
# the APK), and an x86_64 emulator system image for headless debugging.
FROM golang:1.26-bookworm

ENV DEBIAN_FRONTEND=noninteractive
# Use the Yandex Debian mirror: deb.debian.org edge connections stalled during
# large package fetches on the development WSL host under a 1280-MTU tunnel.
ENV APT_OPTS="-o Acquire::ForceIPv4=true -o Acquire::http::Timeout=60 -o Acquire::http::Pipeline-Depth=0 -o Acquire::http::No-Cache=true -o Acquire::Retries=5"
RUN sed -i 's|deb.debian.org|mirror.yandex.ru|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get $APT_OPTS update && apt-get $APT_OPTS install -y --no-install-recommends \
        openjdk-17-jdk-headless unzip zip curl ca-certificates python3 make \
        libasound2 libpulse0 libnss3 libgbm1 libgl1 \
        libx11-6 libxcomposite1 libxcursor1 libxdamage1 libxfixes3 libxi6 \
        libxrandr2 libxrender1 libxtst6 \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_TOOL_OPTIONS="-Djava.net.preferIPv4Stack=true"
ENV ANDROID_HOME=/opt/android-sdk
ENV ANDROID_SDK_ROOT=/opt/android-sdk
ENV ANDROID_NDK_HOME=/opt/android-sdk/ndk/27.2.12479018
ENV PATH=${PATH}:${ANDROID_HOME}/cmdline-tools/latest/bin:${ANDROID_HOME}/platform-tools:${ANDROID_HOME}/emulator

RUN mkdir -p ${ANDROID_HOME}/cmdline-tools \
    && curl -fsSL https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -o /tmp/cmdline-tools.zip \
    && unzip -q /tmp/cmdline-tools.zip -d /tmp/cmdline-tools \
    && mv /tmp/cmdline-tools/cmdline-tools ${ANDROID_HOME}/cmdline-tools/latest \
    && rm -rf /tmp/cmdline-tools /tmp/cmdline-tools.zip

RUN yes | sdkmanager --licenses >/dev/null \
    && sdkmanager --install \
        "platform-tools" \
        "platforms;android-35" \
        "build-tools;35.0.0" \
        "ndk;27.2.12479018" \
        "emulator" \
        "system-images;android-30;default;x86_64" >/dev/null \
    && sdkmanager --list_installed

RUN go install golang.org/x/mobile/cmd/gomobile@latest \
    && go install golang.org/x/mobile/cmd/gobind@latest

# Runtime tools for the emulator integration test (server TUN setup + pgrep).
RUN apt-get $APT_OPTS update && apt-get $APT_OPTS install -y --no-install-recommends iproute2 procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

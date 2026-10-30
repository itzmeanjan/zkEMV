# check=skip=FromPlatformFlagConstDisallowed
# Builds the zkCard APK for arm64 Android target:
#   docker build -f Dockerfile.app --build-arg BUILD_MODE=release \
#     --secret id=zkcard_keystore,src=<keystore.p12> --secret id=zkcard_keystore_password,src=<password file> \
#     --output <dir> .

ARG RUST_IMAGE=rust:1.98.0-slim-trixie@sha256:17d1ba895198f9934c6314ec5346a0d5115372f3243390c3d731e242f35c2f27
ARG JDK_IMAGE=eclipse-temurin:21.0.12_8-jdk-noble@sha256:4d271cd5e0624598cf563342f47281b09cb364bc13acbbd7251f49f83470018d

FROM --platform=linux/amd64 ${JDK_IMAGE} AS sdk
ENV ANDROID_HOME=/opt/android-sdk
ADD https://dl.google.com/android/repository/commandlinetools-linux-16111833_latest.zip /tmp/cmdline-tools.zip
# jni_flutter compiles against android-35.
RUN apt-get update && apt-get install -y --no-install-recommends unzip \
    && echo "e025545c62a8e64c7559119566a569fb1dec5f60  /tmp/cmdline-tools.zip" | sha1sum -c \
    && unzip -q /tmp/cmdline-tools.zip -d /tmp && rm /tmp/cmdline-tools.zip \
    && mkdir -p $ANDROID_HOME/cmdline-tools && mv /tmp/cmdline-tools $ANDROID_HOME/cmdline-tools/latest \
    && yes | $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --licenses > /dev/null \
    && $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --install "platforms;android-36" "build-tools;36.0.0" "ndk;28.2.13676358" \
        "platforms;android-35" "platform-tools"

FROM --platform=linux/amd64 ${RUST_IMAGE} AS native-build
ARG ANDROID_API=24
COPY --from=sdk /opt/android-sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64 /opt/ndk
ENV CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=/opt/ndk/bin/aarch64-linux-android${ANDROID_API}-clang \
    CC_aarch64_linux_android=/opt/ndk/bin/aarch64-linux-android${ANDROID_API}-clang \
    AR_aarch64_linux_android=/opt/ndk/bin/llvm-ar \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

WORKDIR /zkemv/app/native
COPY app/native/rust-toolchain.toml ./
RUN rustup target add aarch64-linux-android
COPY emv/Cargo.toml /zkemv/emv/
COPY emv/src /zkemv/emv/src
COPY app/native/Cargo.toml app/native/Cargo.lock ./
COPY app/native/src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/zkemv/app/native/target \
    cargo build --locked --release --target aarch64-linux-android --lib \
    && cp target/aarch64-linux-android/release/libzkemv.so /

FROM scratch AS native
COPY --from=native-build /libzkemv.so /

FROM sdk AS flutter
ENV BUILDER_UID=1001
RUN apt-get update && apt-get install -y --no-install-recommends git xz-utils \
    && useradd --create-home --uid ${BUILDER_UID} builder \
    && install -d -o builder -g builder /opt/flutter /zkemv
USER builder
ADD --chown=builder --checksum=sha256:2132e990f236f8d22e7c6314b29a191a95b10d7cbcfec9b4e2e303d996652cbb https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_3.47.5-stable.tar.xz /tmp/flutter.tar.xz
RUN tar -xJf /tmp/flutter.tar.xz -C /opt && rm /tmp/flutter.tar.xz
ENV PATH=/opt/flutter/bin:$PATH
RUN dart --disable-analytics && flutter --disable-analytics \
    && flutter config --android-sdk $ANDROID_HOME && flutter precache --android
ADD --chown=builder --checksum=sha256:b266d5ff6b90eada6dc3b20cb090e3731302e553a27c5d3e4df1f0d76beaff06 https://services.gradle.org/distributions/gradle-9.3.1-bin.zip /opt/gradle-9.3.1-bin.zip

FROM flutter AS apk-build
ENV GRADLE_OPTS=-Dorg.gradle.daemon=false
WORKDIR /zkemv/app
COPY --chown=builder app/pubspec.yaml app/pubspec.lock ./
RUN flutter pub get --enforce-lockfile
COPY --chown=builder app/lib lib
COPY --chown=builder app/assets assets
COPY --chown=builder app/android android
RUN grep -Fqx 'distributionUrl=https\://services.gradle.org/distributions/gradle-9.3.1-bin.zip' android/gradle/wrapper/gradle-wrapper.properties \
    || { echo "The app's Gradle wrapper no longer matches /opt/gradle-9.3.1-bin.zip: update Dockerfile.app"; exit 1; } \
    && sed -i 's|^distributionUrl=.*|distributionUrl=file\\:///opt/gradle-9.3.1-bin.zip|' android/gradle/wrapper/gradle-wrapper.properties
COPY --chown=builder --from=native /libzkemv.so android/app/src/main/jniLibs/arm64-v8a/
ARG BUILD_MODE=release
RUN --mount=type=secret,id=zkcard_keystore,required=true,uid=${BUILDER_UID} \
    --mount=type=secret,id=zkcard_keystore_password,required=true,uid=${BUILDER_UID} \
    --mount=type=cache,target=/home/builder/.gradle,sharing=locked,uid=${BUILDER_UID} \
    --mount=type=cache,target=/opt/flutter/packages/flutter_tools/gradle/build,sharing=locked,uid=${BUILDER_UID} \
    --mount=type=cache,target=/opt/flutter/packages/flutter_tools/gradle/.gradle,sharing=locked,uid=${BUILDER_UID} \
    --mount=type=cache,target=/zkemv/app/android/.gradle,sharing=locked,uid=${BUILDER_UID} \
    --mount=type=cache,target=/zkemv/app/build,sharing=locked,uid=${BUILDER_UID} \
    ZKCARD_KEYSTORE=/run/secrets/zkcard_keystore ZKCARD_KEYSTORE_PASSWORD_FILE=/run/secrets/zkcard_keystore_password \
    flutter build apk --${BUILD_MODE} --target-platform android-arm64 \
    && cp build/app/outputs/flutter-apk/app-${BUILD_MODE}.apk /zkemv/

FROM scratch
COPY --from=apk-build /zkemv/app-*.apk /

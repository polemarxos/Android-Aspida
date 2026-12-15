#!/usr/bin/env bash
# Builds libaspida.so (the Go engine) for the Android ABIs into the given jniLibs folder.
# Needs Go and the Android NDK (ANDROID_NDK_HOME, or the newest ndk/ under ANDROID_HOME).
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../app/src/main/jniLibs}"
API=29

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
  SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  NDK=$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1 || true)
fi
[ -d "$NDK" ] || { echo "Android NDK not found (set ANDROID_NDK_HOME)" >&2; exit 1; }
TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
[ -d "$TC" ] || TC="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"

build() {
  local abi=$1 goarch=$2 cc=$3 goarm=${4:-}
  mkdir -p "$OUT/$abi"
  echo "Building $abi"
  CGO_ENABLED=1 GOOS=android GOARCH=$goarch GOARM=$goarm CC="$TC/$cc" \
    CGO_LDFLAGS="-Wl,-z,max-page-size=16384" \
    go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
      -o "$OUT/$abi/libaspida.so" .
  rm -f "$OUT/$abi/libaspida.h"
}

build arm64-v8a arm64 aarch64-linux-android$API-clang
build armeabi-v7a arm armv7a-linux-androideabi$API-clang 7
build x86_64 amd64 x86_64-linux-android$API-clang

#!/usr/bin/env bash
set -euo pipefail

export GOCACHE="${GOCACHE:-/opt/android-env/go-cache/build}"
export GOPATH="${GOPATH:-/opt/android-env/go-cache/pkg}"
export PATH="/opt/android-env/go/bin:$PATH"

NDK_TOOLCHAIN="/opt/android-env/sdk/ndk/26.3.11579264/toolchains/llvm/prebuilt/linux-x86_64/bin"
OUT_BASE="/home/user/vegsh/app/src/main/jniLibs"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cd "$SCRIPT_DIR"

echo "=== Building libvegshcore.so for arm64-v8a ==="
mkdir -p "$OUT_BASE/arm64-v8a"
GOOS=android GOARCH=arm64 CGO_ENABLED=1 \
  CC="$NDK_TOOLCHAIN/aarch64-linux-android24-clang" \
  GOMAXPROCS=2 \
  go build -buildmode=c-shared -trimpath -ldflags="-s -w" \
  -o "$OUT_BASE/arm64-v8a/libvegshcore.so" .
rm -f "$OUT_BASE/arm64-v8a/libvegshcore.h"

echo "=== Building libvegshcore.so for armeabi-v7a ==="
mkdir -p "$OUT_BASE/armeabi-v7a"
GOOS=android GOARCH=arm GOARM=7 CGO_ENABLED=1 \
  CC="$NDK_TOOLCHAIN/armv7a-linux-androideabi24-clang" \
  GOMAXPROCS=2 \
  go build -buildmode=c-shared -trimpath -ldflags="-s -w" \
  -o "$OUT_BASE/armeabi-v7a/libvegshcore.so" .
rm -f "$OUT_BASE/armeabi-v7a/libvegshcore.h"

ls -lh "$OUT_BASE/arm64-v8a/libvegshcore.so" "$OUT_BASE/armeabi-v7a/libvegshcore.so"

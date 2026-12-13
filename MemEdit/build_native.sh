#!/usr/bin/env bash
# Same as build_native.ps1 for Linux/macOS. Usage: ANDROID_NDK_HOME=/path/to/ndk ./build_native.sh
set -euo pipefail
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}"
for abi in arm64-v8a armeabi-v7a x86_64; do
  cmake -S native -B "native/build/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-26 -DANDROID_STL=c++_static -DCMAKE_BUILD_TYPE=Release
  cmake --build "native/build/$abi"
  mkdir -p "app/src/main/jniLibs/$abi"
  cp "native/build/$abi/scanner" "app/src/main/jniLibs/$abi/libscanner.so"
done

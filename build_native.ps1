# Builds the root scanner for each ABI and drops it into jniLibs as libscanner.so.
# Needs: Android NDK (ANDROID_NDK_HOME or -Ndk), cmake and ninja on PATH (both ship in the SDK Manager's CMake package).
param([string]$Ndk = $env:ANDROID_NDK_HOME)
if (-not $Ndk) { throw "Set ANDROID_NDK_HOME or pass -Ndk <path>" }
foreach ($abi in @("arm64-v8a", "armeabi-v7a", "x86_64")) {
  $b = "native/build/$abi"
  cmake -S native -B $b -G Ninja "-DCMAKE_TOOLCHAIN_FILE=$Ndk/build/cmake/android.toolchain.cmake" `
    "-DANDROID_ABI=$abi" "-DANDROID_PLATFORM=android-26" "-DANDROID_STL=c++_static" "-DCMAKE_BUILD_TYPE=Release"
  if ($LASTEXITCODE) { throw "configure failed for $abi" }
  cmake --build $b
  if ($LASTEXITCODE) { throw "build failed for $abi" }
  $dst = "app/src/main/jniLibs/$abi"
  New-Item -ItemType Directory -Force $dst | Out-Null
  Copy-Item "$b/scanner" "$dst/libscanner.so" -Force
}

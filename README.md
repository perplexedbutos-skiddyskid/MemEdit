# MemEdit

Root memory editor for offline games: Kotlin overlay app + native C++ scanner run through `su`.

## Build
1. Native scanner (needs NDK, cmake, ninja):
   - Windows: `./build_native.ps1 -Ndk C:\Android\Sdk\ndk\<version>`
   - Linux/macOS: `ANDROID_NDK_HOME=... ./build_native.sh`
   This writes `app/src/main/jniLibs/<abi>/libscanner.so` (it is an executable renamed so Gradle packages it).
2. App (JDK 17): open the folder in Android Studio, or `gradle wrapper --gradle-version 8.7` once and then
   `./gradlew assembleDebug`, then `adb install -r app/build/outputs/apk/debug/app-debug.apk`.

## Use
Open MemEdit, grant overlay permission, Start overlay, grant root when Magisk asks, open the game,
type the game's package name in the panel, Attach, then New scan / Next scan.

## Scanner protocol (stdin lines, replies end with an OK or ERR line)
PING | FIND <process> | ATTACH <pid> | SCAN <i32|i64|f32|f64> <v> | NEXT <eq v|changed|unchanged|inc|dec>
LIST <start> <count> | COUNT | RESET | WRITE <hexaddr> <type> <v> | FREEZE <hexaddr> <type> <v> | UNFREEZE <hexaddr> | UNFREEZEALL | QUIT

You can test the scanner alone: `adb shell`, `su`, run `/data/app/.../lib/arm64/libscanner.so`, type commands.

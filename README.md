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

## Value types
The overlay's `type` button opens a picker: Auto, Dword, Float, Double, Word, Byte, Qword, Xor, Text UTF-8,
Text UTF-16LE, HEX, Text UTF-8 + UTF-16LE, ARM (x32), Thumb, ARM (x64).

- Integer types accept the signed and the unsigned range of their width. Auto tries every number type the value fits.
- Xor: two adjacent dwords `[A][B]`, value = `A ^ B`. Set writes `value ^ B` into `A` and keeps `B`.
- Text types search the typed text as UTF-8 / UTF-16LE bytes (max 256 bytes). "UTF-8 + UTF-16LE" runs both in one scan.
- HEX: bytes without separators or with spaces, `??` matches any byte.
- ARM (x32), ARM (x64), Thumb search by raw instruction encoding in memory order (little-endian), hex only.
  There is no assembler or disassembler yet, so mnemonics are not accepted or shown.
- Next scan on byte sequences: `eq` re-checks the original pattern, `changed`/`unchanged` compare the bytes, `inc`/`dec` are rejected.

## Speed hack and time jump (arm64 only)
Attach to the game, open the more menu, **Speed hack / time jump…**.
- **Timers:** choose what to change. **Check which are active** marks the ones the game is calling.
  Wall clock and gettimeofday are off by default, as changing them can upset network connections.
- **Speed:** selected timers run at that factor. 1x returns to normal speed.
- **Time jump:** enter seconds (fractions allowed). Selected timers skip forward once.
- Only native calls from the game's own libraries are changed. Java timers and server time are not.
- Apply again after the game loads more libraries. The hook stays until the game restarts.
- Timed waits inside game libraries can stall or spin. If the game freezes, restart it.

## Scanner protocol (stdin lines, replies end with an OK or ERR line)
PING | SPEED <0.1-16> [timers] | JUMP <seconds> [timers] | TIMERS | FIND <process> | ATTACH <pid> | NEXT <eq [v]|changed|unchanged|inc|dec> | COUNT | RESET | UNFREEZE <hexaddr> | UNFREEZEALL | QUIT
SCAN <auto|i8|i16|i32|i64|f32|f64|xor> <v> | SCAN <utf8|utf16|hex|arm32|thumb|arm64> <hexbytes> | SCAN textall <utf8hex> <utf16hex>
LIST <start> <count>  ->  `H <hexaddr> <kind> <F|U> <value>` lines (sequences: `HEX|preview`)
WRITE <hexaddr> <kind> <value|hexbytes> | FREEZE <hexaddr> <kind> <value|hexbytes>   (kind: i8 i16 i32 i64 f32 f64 xor utf8 utf16 hex arm32 thumb arm64)

You can test the scanner alone: `adb shell`, `su`, run `/data/app/.../lib/arm64/libscanner.so`, type commands.

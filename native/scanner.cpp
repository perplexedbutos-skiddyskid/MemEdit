// Root-side memory scanner for MemEdit. Line protocol on stdin/stdout (see README.md).
// Every command gets exactly one terminating line starting with "OK" or "ERR".
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <cstddef>
#include <string>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <ctime>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t kChunk = 1u << 20;          // read granularity, multiple of 8
constexpr size_t kMaxPattern = 256;          // longest byte pattern (text, hex, instruction)
constexpr size_t kMaxHits = 3'000'000;       // memory cap: 24 bytes per hit
constexpr uint64_t kMaxUserAddr = 1ull << 62; // keeps addresses valid as signed off_t
constexpr uint64_t kMaxSnapshotBytes = 8ull << 30;  // fuzzy search: largest snapshot file
constexpr uint64_t kMaxBitmapBytes = 512ull << 20;  // fuzzy search: largest candidate bitmap in RAM
constexpr size_t kMaxProcs = 4096;                 // PROCS: most processes listed

// Value kinds. The first seven are numbers, the rest are byte sequences.
// Xor is two adjacent dwords [A][B] at addr and addr+4; its value is A ^ B (shown as a signed 32-bit number).
enum class Kind : uint8_t { I8, I16, I32, I64, F32, F64, Xor, Utf8, Utf16, Hex, Arm32, Thumb, Arm64, Count };
constexpr size_t kKindCount = static_cast<size_t>(Kind::Count);

const char* kindName(Kind k) {
  static const char* names[kKindCount] = {"i8",   "i16",  "i32",   "i64",   "f32",  "f64", "xor",
                                          "utf8", "utf16", "hex", "arm32", "thumb", "arm64"};
  return names[static_cast<size_t>(k)];
}

bool parseKind(const std::string& s, Kind& k) {
  for (size_t i = 0; i < kKindCount; ++i)
    if (s == kindName(static_cast<Kind>(i))) { k = static_cast<Kind>(i); return true; }
  return false;
}

bool isSeq(Kind k) { return k >= Kind::Utf8; }

// Bytes a numeric value occupies in the target (Xor reads two dwords).
size_t numericSize(Kind k) {
  switch (k) {
    case Kind::I8: return 1;
    case Kind::I16: return 2;
    case Kind::I32: case Kind::F32: return 4;
    default: return 8;  // I64, F64, Xor
  }
}

// Alignment used while scanning. 64-bit values are scanned on 4-byte steps, as before.
size_t scanStep(Kind k) {
  switch (k) {
    case Kind::I8: case Kind::Utf8: case Kind::Hex: return 1;
    case Kind::I16: case Kind::Utf16: case Kind::Thumb: return 2;
    default: return 4;
  }
}

bool validSeqLength(Kind k, size_t n) {
  if (n == 0 || n > kMaxPattern) return false;
  switch (k) {
    case Kind::Arm32: case Kind::Arm64: return n == 4;
    case Kind::Thumb: return n == 2 || n == 4;
    case Kind::Utf16: return n % 2 == 0;
    default: return true;
  }
}

bool parseIntRange(const std::string& s, long long lo, long long hi, long long& v) {
  errno = 0;
  char* end = nullptr;
  v = strtoll(s.c_str(), &end, 10);
  return !errno && end != s.c_str() && !*end && v >= lo && v <= hi;
}

// Raw little-endian bits of a numeric value, zero-extended to 64 bits.
// Integer kinds accept both the signed and the unsigned range of their width, like GameGuardian.
bool parseValue(Kind k, const std::string& s, uint64_t& bits) {
  if (s.empty() || isSeq(k)) return false;
  long long v = 0;
  switch (k) {
    case Kind::I8:
      if (!parseIntRange(s, INT8_MIN, UINT8_MAX, v)) return false;
      bits = static_cast<uint8_t>(v);
      return true;
    case Kind::I16:
      if (!parseIntRange(s, INT16_MIN, UINT16_MAX, v)) return false;
      bits = static_cast<uint16_t>(v);
      return true;
    case Kind::I32:
    case Kind::Xor:
      if (!parseIntRange(s, INT32_MIN, UINT32_MAX, v)) return false;
      bits = static_cast<uint32_t>(v);
      return true;
    case Kind::I64: {
      errno = 0;
      char* end = nullptr;
      if (s[0] == '-') {
        long long x = strtoll(s.c_str(), &end, 10);
        if (errno || end == s.c_str() || *end) return false;
        bits = static_cast<uint64_t>(x);
      } else {
        unsigned long long x = strtoull(s.c_str(), &end, 10);
        if (errno || end == s.c_str() || *end) return false;
        bits = x;
      }
      return true;
    }
    case Kind::F32: {
      errno = 0;
      char* end = nullptr;
      float f = strtof(s.c_str(), &end);
      if (errno || end == s.c_str() || *end || !std::isfinite(f)) return false;
      uint32_t u;
      std::memcpy(&u, &f, sizeof u);
      bits = u;
      return true;
    }
    case Kind::F64: {
      errno = 0;
      char* end = nullptr;
      double d = strtod(s.c_str(), &end);
      if (errno || end == s.c_str() || *end || !std::isfinite(d)) return false;
      std::memcpy(&bits, &d, sizeof bits);
      return true;
    }
    default: return false;
  }
}

std::string formatValue(Kind k, uint64_t bits) {
  char buf[64];
  switch (k) {
    case Kind::I8: snprintf(buf, sizeof buf, "%d", static_cast<int>(static_cast<int8_t>(static_cast<uint8_t>(bits)))); break;
    case Kind::I16: snprintf(buf, sizeof buf, "%d", static_cast<int>(static_cast<int16_t>(static_cast<uint16_t>(bits)))); break;
    case Kind::I32: case Kind::Xor:
      snprintf(buf, sizeof buf, "%d", static_cast<int32_t>(static_cast<uint32_t>(bits)));
      break;
    case Kind::I64: snprintf(buf, sizeof buf, "%lld", static_cast<long long>(bits)); break;
    case Kind::F32: {
      uint32_t u = static_cast<uint32_t>(bits);
      float f;
      std::memcpy(&f, &u, sizeof f);
      snprintf(buf, sizeof buf, "%.7g", static_cast<double>(f));
      break;
    }
    case Kind::F64: {
      double d;
      std::memcpy(&d, &bits, sizeof d);
      snprintf(buf, sizeof buf, "%.15g", d);
      break;
    }
    default: buf[0] = 0;
  }
  return buf;
}

// Floats compare with a tolerance of 1e-4 * max(1, |b|) so typed decimals match stored floats.
int compareFloating(double x, double y) {
  if (!std::isfinite(x) || !std::isfinite(y)) return 2;
  double tol = 1e-4 * std::max(1.0, std::fabs(y));
  double d = x - y;
  if (std::fabs(d) <= tol) return 0;
  return d < 0 ? -1 : 1;
}

template <typename T>
int compareInts(T x, T y) { return x < y ? -1 : (x > y ? 1 : 0); }

// Returns -1, 0, 1 for a<b, a==b, a>b, or 2 when not comparable (NaN/Inf or a byte sequence).
int compareValues(Kind k, uint64_t a, uint64_t b) {
  switch (k) {
    case Kind::I8: return compareInts(static_cast<int8_t>(static_cast<uint8_t>(a)), static_cast<int8_t>(static_cast<uint8_t>(b)));
    case Kind::I16: return compareInts(static_cast<int16_t>(static_cast<uint16_t>(a)), static_cast<int16_t>(static_cast<uint16_t>(b)));
    case Kind::I32: case Kind::Xor:
      return compareInts(static_cast<int32_t>(static_cast<uint32_t>(a)), static_cast<int32_t>(static_cast<uint32_t>(b)));
    case Kind::I64: return compareInts(static_cast<int64_t>(a), static_cast<int64_t>(b));
    case Kind::F32: {
      uint32_t ua = static_cast<uint32_t>(a), ub = static_cast<uint32_t>(b);
      float x, y;
      std::memcpy(&x, &ua, sizeof x);
      std::memcpy(&y, &ub, sizeof y);
      return compareFloating(x, y);
    }
    case Kind::F64: {
      double x, y;
      std::memcpy(&x, &a, sizeof x);
      std::memcpy(&y, &b, sizeof y);
      return compareFloating(x, y);
    }
    default: return 2;
  }
}

// Value of a numeric kind sign-extended to 64 bits (Xor behaves like a signed dword).
int64_t signedValue(Kind k, uint64_t b) {
  switch (k) {
    case Kind::I8: return static_cast<int8_t>(static_cast<uint8_t>(b));
    case Kind::I16: return static_cast<int16_t>(static_cast<uint16_t>(b));
    case Kind::I32: case Kind::Xor: return static_cast<int32_t>(static_cast<uint32_t>(b));
    default: return static_cast<int64_t>(b);
  }
}

double floatingValue(Kind k, uint64_t b) {
  if (k == Kind::F32) {
    uint32_t u = static_cast<uint32_t>(b);
    float f;
    std::memcpy(&f, &u, sizeof f);
    return f;
  }
  double d;
  std::memcpy(&d, &b, sizeof d);
  return d;
}

bool isFloatKind(Kind k) { return k == Kind::F32 || k == Kind::F64; }

// What a number is compared against: a single value, a closed range "lo~hi", or a delta for the "by" modes.
struct NumTarget {
  uint64_t lo = 0, hi = 0;  // raw bits; lo == hi unless range
  bool range = false;
  long long deltaInt = 0;   // integer kinds, "inc by" / "dec by"
  double deltaFp = 0;       // float kinds
};

bool matchTarget(Kind k, uint64_t cur, const NumTarget& t) {
  if (!t.range) return compareValues(k, cur, t.lo) == 0;
  int a = compareValues(k, cur, t.lo), b = compareValues(k, cur, t.hi);
  return a != 2 && b != 2 && a >= 0 && b <= 0;
}

// Delta checks use the stored values as signed numbers. dir = +1: cur - prev == delta, dir = -1: prev - cur == delta.
bool matchDelta(Kind k, uint64_t cur, uint64_t prev, const NumTarget& t, int dir) {
  if (isFloatKind(k)) {
    double c = floatingValue(k, cur), p = floatingValue(k, prev);
    if (!std::isfinite(c) || !std::isfinite(p)) return false;
    double diff = dir > 0 ? c - p : p - c;
    return std::fabs(diff - t.deltaFp) <= 1e-4 * std::max(1.0, std::fabs(t.deltaFp));
  }
  int64_t c = signedValue(k, cur), p = signedValue(k, prev), diff = 0;
  if (dir > 0 ? __builtin_sub_overflow(c, p, &diff) : __builtin_sub_overflow(p, c, &diff)) return false;
  return diff == t.deltaInt;
}

// Number argument: "v" or a closed range "lo~hi" (both ends in the type's own syntax, lo <= hi).
bool parseTarget(Kind k, const std::string& s, NumTarget& t) {
  t = NumTarget{};
  size_t tilde = s.find('~');
  if (tilde == std::string::npos) {
    if (!parseValue(k, s, t.lo)) return false;
    t.hi = t.lo;
    return true;
  }
  if (!parseValue(k, s.substr(0, tilde), t.lo) || !parseValue(k, s.substr(tilde + 1), t.hi)) return false;
  t.range = true;
  return compareValues(k, t.lo, t.hi) <= 0;
}

bool parseDelta(Kind k, const std::string& s, NumTarget& t) {
  t = NumTarget{};
  if (s.empty() || isSeq(k)) return false;
  errno = 0;
  char* end = nullptr;
  if (isFloatKind(k)) {
    double d = strtod(s.c_str(), &end);
    if (errno || end == s.c_str() || *end || !std::isfinite(d)) return false;
    t.deltaFp = d;
    return true;
  }
  long long v = strtoll(s.c_str(), &end, 10);
  if (errno || end == s.c_str() || *end) return false;
  t.deltaInt = v;
  return true;
}

// ---- byte sequences (text, hex, instruction encodings) ----

struct Pattern {
  std::vector<uint8_t> bytes, mask;  // mask 0xFF = must match, 0x00 = wildcard byte
  bool wild = false;
};

int hexDigit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Hex bytes without separators, e.g. "48656C6C6F" or "48??6C" when wildcards are allowed.
bool parseHexPattern(const std::string& s, bool allowWild, Pattern& p) {
  if (s.empty() || s.size() % 2 != 0 || s.size() / 2 > kMaxPattern) return false;
  p = Pattern{};
  bool anyFixed = false;
  for (size_t i = 0; i < s.size(); i += 2) {
    if (s[i] == '?' && s[i + 1] == '?') {
      if (!allowWild) return false;
      p.bytes.push_back(0);
      p.mask.push_back(0);
      p.wild = true;
      continue;
    }
    int h = hexDigit(s[i]), l = hexDigit(s[i + 1]);
    if (h < 0 || l < 0) return false;
    p.bytes.push_back(static_cast<uint8_t>(h << 4 | l));
    p.mask.push_back(0xFF);
    anyFixed = true;
  }
  return anyFixed;
}

bool matchPattern(const uint8_t* d, const Pattern& p) {
  if (!p.wild) return std::memcmp(d, p.bytes.data(), p.bytes.size()) == 0;
  for (size_t i = 0; i < p.bytes.size(); ++i)
    if ((d[i] ^ p.bytes[i]) & p.mask[i]) return false;
  return true;
}

uint64_t fnv1a(const uint8_t* d, size_t n) {
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < n; ++i) { h ^= d[i]; h *= 1099511628211ull; }
  return h;
}

// "HEX|preview": up to 24 bytes as hex, then the same bytes as printable text (UTF-16LE shows the low bytes).
std::string formatSequence(Kind k, const uint8_t* d, size_t n) {
  static const char* hexd = "0123456789ABCDEF";
  const size_t shown = std::min<size_t>(n, 24);
  std::string out;
  for (size_t i = 0; i < shown; ++i) { out += hexd[d[i] >> 4]; out += hexd[d[i] & 15]; }
  if (n > shown) out += "..";
  out += '|';
  if (k == Kind::Utf16) {
    for (size_t i = 0; i + 1 < shown; i += 2) out += (d[i + 1] == 0 && d[i] >= 32 && d[i] < 127) ? static_cast<char>(d[i]) : '.';
  } else {
    for (size_t i = 0; i < shown; ++i) out += (d[i] >= 32 && d[i] < 127) ? static_cast<char>(d[i]) : '.';
  }
  return out;
}

uint64_t xorDecode(const uint8_t* d) {
  uint32_t a, b;
  std::memcpy(&a, d, 4);
  std::memcpy(&b, d + 4, 4);
  return a ^ b;
}

// Numeric value at d (little-endian host assumed: all Android ABIs).
uint64_t loadValue(Kind k, const uint8_t* d) {
  if (k == Kind::Xor) return xorDecode(d);
  uint64_t v = 0;
  std::memcpy(&v, d, numericSize(k));
  return v;
}

// Region classes, named like GameGuardian's memory ranges. The classification is a heuristic on the /proc/<pid>/maps
// path and permissions, not an exact copy of GameGuardian's rules.
enum Cls : uint32_t {
  C_CH = 1u << 0,   // Ch: [heap]
  C_CA = 1u << 1,   // Ca: malloc arenas (scudo, jemalloc, libc_malloc)
  C_CD = 1u << 2,   // Cd: writable data of mapped files (.so .data)
  C_CB = 1u << 3,   // Cb: .bss (named, or anonymous right after a file mapping)
  C_JH = 1u << 4,   // Jh: ART heap spaces
  C_J = 1u << 5,    // J: other dalvik/ART mappings
  C_A = 1u << 6,    // A: anonymous
  C_AS = 1u << 7,   // As: ashmem
  C_S = 1u << 8,    // S: stacks
  C_V = 1u << 9,    // V: device / dmabuf (video, GPU)
  C_XA = 1u << 10,  // Xa: executable code of the app (/data, /mnt)
  C_XS = 1u << 11,  // Xs: executable code of the system
  C_O = 1u << 12,   // O: other writable private mappings
  C_SY = 1u << 13,  // Sy: writable data of the system image
};
struct ClsName { const char* tok; uint32_t bit; };
constexpr ClsName kClsNames[] = {{"Ch", C_CH}, {"Ca", C_CA}, {"Cd", C_CD}, {"Cb", C_CB}, {"Jh", C_JH}, {"J", C_J},
                                 {"A", C_A},   {"As", C_AS}, {"S", C_S},   {"V", C_V},   {"Xa", C_XA}, {"Xs", C_XS},
                                 {"O", C_O},   {"Sy", C_SY}};
// Default = what the scanner searched before ranges existed: private rw memory except system data, devices and ashmem.
constexpr uint32_t kDefaultMask = C_CH | C_CA | C_CD | C_CB | C_JH | C_J | C_A | C_S | C_O;
constexpr uint32_t kAllMask = (1u << 14) - 1;
uint32_t gRangeMask = kDefaultMask;

struct Region {
  uint64_t start = 0, end = 0;
  bool r = false, w = false, x = false, priv = false;
  std::string path;
  uint32_t cls = 0;
};

bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

bool contains(const std::string& s, const char* p) { return s.find(p) != std::string::npos; }

bool isSystemPath(const std::string& p) {
  static const char* sys[] = {"/system", "/vendor", "/apex", "/product", "/odm"};
  for (const char* s : sys)
    if (startsWith(p, s)) return true;
  return false;
}

uint32_t classify(const Region& r, const Region* prev) {
  if (!r.r) return 0;
  if (startsWith(r.path, "[vvar") || startsWith(r.path, "[vdso") || startsWith(r.path, "[vsyscall")) return 0;
  if (r.x) {  // code: only private-or-shared readable executable file mappings are of interest
    if (isSystemPath(r.path)) return C_XS;
    if (startsWith(r.path, "/data/") || startsWith(r.path, "/mnt/")) return C_XA;
    return 0;
  }
  if (!r.w || !r.priv) return 0;
  const std::string& p = r.path;
  if (contains(p, "dalvik-main space") || contains(p, "dalvik-large object space") ||
      contains(p, "dalvik-zygote space") || contains(p, "dalvik-non moving space") ||
      contains(p, "dalvik-free list large object space"))
    return C_JH;
  if (contains(p, "dalvik-")) return C_J;
  if (startsWith(p, "/dev/ashmem")) return C_AS;
  if (startsWith(p, "/dev/") || startsWith(p, "/dmabuf")) return C_V;
  if (startsWith(p, "[stack")) return C_S;
  if (startsWith(p, "[heap]")) return C_CH;
  if (contains(p, "scudo") || contains(p, "libc_malloc") || contains(p, "jemalloc") || contains(p, "GWP-ASan")) return C_CA;
  if (contains(p, ".bss")) return C_CB;
  if (p.empty()) {
    bool afterFile = prev && prev->end == r.start && prev->r && prev->w && !prev->path.empty() && prev->path[0] == '/';
    return afterFile ? C_CB : C_A;
  }
  if (isSystemPath(p)) return C_SY;
  if (p[0] == '/') return contains(p, ".so") ? C_CD : C_O;
  if (startsWith(p, "[anon:")) return C_A;
  return C_O;
}

std::vector<Region> readMaps(int pid, bool& ok) {
  std::vector<Region> out;
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/maps", pid);
  FILE* f = fopen(p, "r");
  ok = f != nullptr;
  if (!f) return out;
  static char line[4096];
  while (fgets(line, sizeof line, f)) {
    unsigned long long s = 0, e = 0, off = 0;
    char perms[8] = {0};
    int n = 0;
    if (sscanf(line, "%llx-%llx %7s %llx %*s %*s %n", &s, &e, perms, &off, &n) < 4 || n <= 0) continue;
    Region rg;
    rg.start = s;
    rg.end = e;
    rg.r = perms[0] == 'r';
    rg.w = perms[1] == 'w';
    rg.x = perms[2] == 'x';
    rg.priv = perms[3] == 'p';
    rg.path = line + n;
    while (!rg.path.empty() && (rg.path.back() == '\n' || rg.path.back() == ' ')) rg.path.pop_back();
    if (rg.end > rg.start && rg.end < kMaxUserAddr) {
      rg.cls = classify(rg, out.empty() ? nullptr : &out.back());
      out.push_back(std::move(rg));
    }
  }
  fclose(f);
  return out;
}

bool scannable(const Region& r) { return (r.cls & gRangeMask) != 0; }

std::string readCmdline(int pid) {
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/cmdline", pid);
  FILE* f = fopen(p, "r");
  if (!f) return {};
  char buf[512];
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = 0;
  return std::string(buf);  // up to the first NUL: the process name
}

int findPid(const std::string& name) {
  DIR* d = opendir("/proc");
  if (!d) return -1;
  int found = -1;
  while (dirent* e = readdir(d)) {
    char* end = nullptr;
    long pid = strtol(e->d_name, &end, 10);
    if (*end || pid <= 0) continue;
    if (readCmdline(static_cast<int>(pid)) == name) { found = static_cast<int>(pid); break; }
  }
  closedir(d);
  return found;
}

// One match. 'prev' is the numeric value (raw bits) or an FNV-1a hash of the bytes for sequences; 'len' is the
// number of target bytes the match covers.
struct Hit { uint64_t addr; uint64_t prev; uint16_t len; Kind kind; };

// What a freeze keeps writing: numeric bits, or the bytes of a sequence.
struct Frozen { Kind kind; uint64_t bits; std::vector<uint8_t> bytes; };

// gFd and gFrozen are shared with the freeze thread and guarded by gMx (only the main thread writes them).
std::mutex gMx;
int gFd = -1;
std::map<uint64_t, Frozen> gFrozen;
std::atomic<bool> gQuit{false};

int gPid = 0;
std::string gCmdline;
std::vector<Hit> gHits;
std::map<Kind, Pattern> gPatterns;  // patterns of the last SCAN, used by NEXT eq on sequences
bool gTruncated = false;

// Fuzzy search state (see cmdFuzzyNext); null when no fuzzy search is active.
struct FuzzyRegion {
  uint64_t start, end, fileOff;
  std::vector<uint64_t> bits;  // bit i = position start + i * step
};
struct Fuzzy {
  Kind kind = Kind::I32;
  size_t len = 4, step = 4;
  int fd = -1;
  std::vector<FuzzyRegion> regions;
  uint64_t count = 0;
  ~Fuzzy() { if (fd >= 0) close(fd); }
};
std::unique_ptr<Fuzzy> gFuzzy;


bool readBytes(uint64_t addr, void* buf, size_t len) {
  if (addr >= kMaxUserAddr) return false;
  return pread(gFd, buf, len, static_cast<off_t>(addr)) == static_cast<ssize_t>(len);
}

bool writeBytes(uint64_t addr, const void* buf, size_t len) {
  if (addr >= kMaxUserAddr) return false;
  return pwrite(gFd, buf, len, static_cast<off_t>(addr)) == static_cast<ssize_t>(len);
}

// Writes a value. Numbers: 'bits'. Sequences: 'bytes'. Xor: keeps the key dword at addr+4 and stores value ^ key at addr.
bool applyValue(Kind k, uint64_t addr, uint64_t bits, const std::vector<uint8_t>& bytes) {
  if (isSeq(k)) return !bytes.empty() && writeBytes(addr, bytes.data(), bytes.size());
  if (k == Kind::Xor) {
    uint32_t key = 0;
    if (!readBytes(addr + 4, &key, 4)) return false;
    uint32_t enc = static_cast<uint32_t>(bits) ^ key;
    return writeBytes(addr, &enc, 4);
  }
  return writeBytes(addr, &bits, numericSize(k));
}

void freezeLoop() {
  while (!gQuit) {
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    std::lock_guard<std::mutex> lk(gMx);
    if (gFd < 0) continue;
    for (const auto& [addr, f] : gFrozen) applyValue(f.kind, addr, f.bits, f.bytes);
  }
}

void detach() {
  std::lock_guard<std::mutex> lk(gMx);
  if (gFd >= 0) close(gFd);
  gFd = -1;
  gFrozen.clear();
  gHits.clear();
  gPatterns.clear();
  gFuzzy.reset();
  gPid = 0;
  gCmdline.clear();
}

void reply(const std::string& s) {
  fputs(s.c_str(), stdout);
  fputc('\n', stdout);
  fflush(stdout);
}

bool requireAttached() {
  if (gFd < 0 || gPid <= 0) { reply("ERR not attached"); return false; }
  if (readCmdline(gPid) != gCmdline) {
    detach();
    reply("ERR target process exited (detached)");
    return false;
  }
  return true;
}

bool rangeWritable(uint64_t addr, size_t len) {
  bool ok = false;
  for (const Region& r : readMaps(gPid, ok))
    if (r.r && (r.w || r.x) && addr >= r.start && addr + len <= r.end) return true;
  return false;
}

// Current value of a hit: numeric bits, or the hash of the bytes. 'raw' (kMaxPattern bytes) receives the bytes if not null.
bool readHit(const Hit& h, uint64_t& cur, uint8_t* raw) {
  uint8_t local[kMaxPattern];
  uint8_t* b = raw ? raw : local;
  if (h.len == 0 || h.len > kMaxPattern || !readBytes(h.addr, b, h.len)) return false;
  cur = isSeq(h.kind) ? fnv1a(b, h.len) : loadValue(h.kind, b);
  return true;
}

void cmdPing() {
  char b[64];
  snprintf(b, sizeof b, "OK pong uid=%d", static_cast<int>(geteuid()));
  reply(b);
}

void cmdFind(std::istringstream& is) {
  std::string name;
  is >> name;
  if (name.empty()) { reply("ERR usage: FIND <process name>"); return; }
  int pid = findPid(name);
  if (pid < 0) { reply("ERR process not running: " + name); return; }
  reply("OK " + std::to_string(pid));
}

// PROCS: one "S <pid> <uid> <rss kB> <name>" line per live process that has a cmdline (kernel threads have none),
// then "OK <count>". <name> is the same string ATTACH records, so a listed entry attaches to exactly that pid.
void cmdProcs() {
  DIR* d = opendir("/proc");
  if (!d) { reply(std::string("ERR open /proc: ") + strerror(errno)); return; }
  const long long pageKb = sysconf(_SC_PAGESIZE) / 1024;
  size_t n = 0;
  while (dirent* e = readdir(d)) {
    char* end = nullptr;
    long pid = strtol(e->d_name, &end, 10);
    if (*end || pid <= 0) continue;
    std::string name = readCmdline(static_cast<int>(pid));
    if (name.empty()) continue;
    char p[64];
    snprintf(p, sizeof p, "/proc/%ld", pid);
    struct stat st;
    if (stat(p, &st) != 0) continue;  // exited while listing
    long long rssKb = 0;
    snprintf(p, sizeof p, "/proc/%ld/statm", pid);
    if (FILE* f = fopen(p, "r")) {
      long long size = 0, resident = 0;
      if (fscanf(f, "%lld %lld", &size, &resident) == 2) rssKb = resident * pageKb;
      fclose(f);
    }
    for (char& c : name) if (static_cast<unsigned char>(c) < 0x20) c = '?';  // keep the reply one line per process
    reply("S " + std::to_string(pid) + " " + std::to_string(static_cast<unsigned long>(st.st_uid)) + " " +
          std::to_string(rssKb) + " " + name);
    if (++n >= kMaxProcs) break;
  }
  closedir(d);
  reply("OK " + std::to_string(n));
}

void cmdAttach(std::istringstream& is) {
  long pid = 0;
  is >> pid;
  if (pid <= 0) { reply("ERR usage: ATTACH <pid>"); return; }
  std::string cmd = readCmdline(static_cast<int>(pid));
  if (cmd.empty()) { reply("ERR no such process or empty cmdline"); return; }
  char p[64];
  snprintf(p, sizeof p, "/proc/%ld/mem", pid);
  int fd = open(p, O_RDWR | O_CLOEXEC);
  if (fd < 0) { reply(std::string("ERR open ") + p + ": " + strerror(errno)); return; }
  detach();
  {
    std::lock_guard<std::mutex> lk(gMx);
    gFd = fd;
  }
  gPid = static_cast<int>(pid);
  gCmdline = cmd;
  reply("OK attached " + cmd);
}

struct Matcher {
  Kind kind;
  size_t len;
  size_t step;
  NumTarget target; // numbers only
  Pattern pat;      // sequences only
};

Matcher numericMatcher(Kind k, const NumTarget& t) { return {k, numericSize(k), scanStep(k), t, {}}; }

bool sequenceMatcher(Kind k, const std::string& hex, Matcher& m) {
  Pattern p;
  if (!parseHexPattern(hex, k == Kind::Hex, p) || !validSeqLength(k, p.bytes.size())) return false;
  m = {k, p.bytes.size(), scanStep(k), NumTarget{}, std::move(p)};
  return true;
}

// SCAN <type> <arg...>   numbers: auto|i8|i16|i32|i64|f32|f64|xor <value>
//                        sequences: utf8|utf16|hex|arm32|thumb|arm64 <hexbytes>   (hex also takes ?? wildcards)
//                        textall <utf8hex> <utf16hex>: the same text in both encodings
//                        fuzzy <i8|i16|i32|i64|f32|f64>: unknown initial value (snapshot, see NEXT)
//                        numbers also take a closed range "lo~hi"
const char* kScanUsage =
    "ERR usage: SCAN <auto|i8|i16|i32|i64|f32|f64|xor> <value> | SCAN <utf8|utf16|hex|arm32|thumb|arm64> <hexbytes> | "
    "SCAN textall <utf8hex> <utf16hex> | SCAN fuzzy <i8|i16|i32|i64|f32|f64>";

bool buildMatchers(const std::string& type, std::istringstream& is, std::vector<Matcher>& out, std::string& err) {
  err = kScanUsage;
  if (type == "auto") {
    std::string vs;
    is >> vs;
    for (Kind k : {Kind::I32, Kind::F32, Kind::F64, Kind::I64, Kind::I16, Kind::I8}) {
      NumTarget t;
      if (parseTarget(k, vs, t)) out.push_back(numericMatcher(k, t));
    }
    if (out.empty()) err = "ERR value is not valid for any numeric type";
    return !out.empty();
  }
  if (type == "textall") {
    std::string u8, u16;
    is >> u8 >> u16;
    Matcher a, b;
    if (!sequenceMatcher(Kind::Utf8, u8, a) || !sequenceMatcher(Kind::Utf16, u16, b)) return false;
    out.push_back(std::move(a));
    out.push_back(std::move(b));
    return true;
  }
  Kind k;
  if (!parseKind(type, k)) return false;
  std::string arg;
  is >> arg;
  if (isSeq(k)) {
    Matcher m;
    if (!sequenceMatcher(k, arg, m)) {
      err = k == Kind::Arm32 || k == Kind::Arm64 ? "ERR instruction encoding must be exactly 4 bytes"
            : k == Kind::Thumb                    ? "ERR Thumb encoding must be 2 or 4 bytes"
                                                  : kScanUsage;
      return false;
    }
    out.push_back(std::move(m));
    return true;
  }
  NumTarget t;
  if (!parseTarget(k, arg, t)) return false;
  out.push_back(numericMatcher(k, t));
  return true;
}

void cmdFuzzyStart(std::istringstream& is);

// ---- parallel scanning ----
// Worker threads pull 1 MiB chunks from a shared counter. Only the command thread writes to stdout: while the workers
// run it prints "P <done> <total>" progress lines (about 10 per second), then one "I <bytes> <ms> <threads>" line.
using Clock = std::chrono::steady_clock;

size_t defaultThreads() {
  unsigned hw = std::thread::hardware_concurrency();
  return std::clamp<unsigned>(hw ? hw : 4, 1u, 8u);
}
size_t gThreads = defaultThreads();

struct Progress {
  std::atomic<uint64_t> done{0};
  uint64_t total = 0;
};

// Set once the number of collected hits reaches kMaxHits; the workers then stop early.
struct Shared {
  std::atomic<uint64_t> total{0};
  std::atomic<bool> stop{false};
};

template <class Fn>
void parallelFor(size_t n, Progress& pg, Fn fn) {
  const size_t nt = std::max<size_t>(1, std::min(gThreads, n));
  std::atomic<size_t> next{0};
  std::atomic<size_t> running{nt};
  std::vector<std::thread> ts;
  ts.reserve(nt);
  for (size_t t = 0; t < nt; ++t)
    ts.emplace_back([&, t] {
      for (;;) {
        size_t i = next.fetch_add(1, std::memory_order_relaxed);
        if (i >= n) break;
        fn(i, t);
      }
      running.fetch_sub(1);
    });
  auto last = Clock::now();
  uint64_t lastSent = ~0ull;
  while (running.load() > 0) {
    std::this_thread::sleep_for(std::chrono::milliseconds(4));
    auto now = Clock::now();
    if (now - last < std::chrono::milliseconds(100)) continue;
    last = now;
    uint64_t d = pg.done.load();
    if (pg.total && d != lastSent) {
      lastSent = d;
      char b[64];
      snprintf(b, sizeof b, "P %llu %llu", static_cast<unsigned long long>(std::min(d, pg.total)), static_cast<unsigned long long>(pg.total));
      reply(b);
    }
  }
  for (auto& t : ts) t.join();
}

void replyInfo(uint64_t bytes, Clock::time_point t0) {
  long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
  char b[96];
  snprintf(b, sizeof b, "I %llu %lld %zu", static_cast<unsigned long long>(bytes), ms, gThreads);
  reply(b);
}

struct Chunk { uint64_t pos, end; };  // chunk = [pos, pos + kChunk) inside the region that ends at 'end'

std::vector<Chunk> chunksOf(const std::vector<Region>& regions, uint64_t& total) {
  std::vector<Chunk> out;
  total = 0;
  for (const Region& r : regions) {
    if (!scannable(r)) continue;
    total += r.end - r.start;
    for (uint64_t pos = r.start; pos < r.end; pos += kChunk) out.push_back({pos, r.end});
  }
  return out;
}

// ---- inner loops ----
// Positions are checked in blocks of 64: the first loop only ORs the comparison results (the compiler vectorizes it),
// the second loop, run only for blocks that contain a match, finds which positions matched.
template <size_t Step, class Load, class Pred, class Emit>
inline void scanBlocks(const uint8_t* d, size_t nPos, const std::atomic<bool>& stop, Load load, Pred pred, Emit emit) {
  constexpr size_t B = 64;
  size_t p = 0;
  for (; p + B <= nPos; p += B) {
    const uint8_t* q = d + p * Step;
    unsigned any = 0;
    for (size_t j = 0; j < B; ++j) any |= static_cast<unsigned>(pred(load(q + j * Step)));
    if (!any) continue;
    if (stop.load(std::memory_order_relaxed)) return;
    for (size_t j = 0; j < B; ++j)
      if (pred(load(q + j * Step))) emit((p + j) * Step);
  }
  for (; p < nPos; ++p)
    if (pred(load(d + p * Step))) emit(p * Step);
}

template <class T>
struct LoadT {
  T operator()(const uint8_t* q) const { T v; std::memcpy(&v, q, sizeof v); return v; }
};
struct LoadXor {
  int32_t operator()(const uint8_t* q) const {
    uint32_t a, b;
    std::memcpy(&a, q, 4);
    std::memcpy(&b, q + 4, 4);
    return static_cast<int32_t>(a ^ b);
  }
};

template <class T, size_t Step, class Load, class Emit>
void scanInts(const Matcher& m, const uint8_t* d, size_t nPos, const std::atomic<bool>& stop, Emit emit) {
  const T lo = static_cast<T>(m.target.lo), hi = static_cast<T>(m.target.hi);
  if (m.target.range) scanBlocks<Step>(d, nPos, stop, Load{}, [lo, hi](T v) { return v >= lo && v <= hi; }, emit);
  else scanBlocks<Step>(d, nPos, stop, Load{}, [lo](T v) { return v == lo; }, emit);
}

// Floats are pre-filtered against the tolerance interval widened by one ulp; the caller confirms with matchTarget,
// so the result is identical to the old per-value compare.
template <class F, class Emit>
void scanFloats(const Matcher& m, const uint8_t* d, size_t nPos, const std::atomic<bool>& stop, Emit emit) {
  const double lo = floatingValue(m.kind, m.target.lo), hi = floatingValue(m.kind, m.target.hi);
  const double loD = lo - 1e-4 * std::max(1.0, std::fabs(lo)), hiD = hi + 1e-4 * std::max(1.0, std::fabs(hi));
  const F inf = std::numeric_limits<F>::infinity();
  const F loF = std::nextafter(static_cast<F>(loD), -inf), hiF = std::nextafter(static_cast<F>(hiD), inf);
  scanBlocks<4>(d, nPos, stop, LoadT<F>{}, [loF, hiF](F v) { return v >= loF && v <= hiF; }, emit);
}

template <class Emit>
void scanNumeric(const Matcher& m, const uint8_t* d, size_t got, const std::atomic<bool>& stop, Emit emit) {
  if (got < m.len) return;
  const size_t nPos = std::min(kChunk / m.step, (got - m.len) / m.step + 1);
  switch (m.kind) {
    case Kind::I8: scanInts<int8_t, 1, LoadT<int8_t>>(m, d, nPos, stop, emit); break;
    case Kind::I16: scanInts<int16_t, 2, LoadT<int16_t>>(m, d, nPos, stop, emit); break;
    case Kind::I32: scanInts<int32_t, 4, LoadT<int32_t>>(m, d, nPos, stop, emit); break;
    case Kind::I64: scanInts<int64_t, 4, LoadT<int64_t>>(m, d, nPos, stop, emit); break;
    case Kind::Xor: scanInts<int32_t, 4, LoadXor>(m, d, nPos, stop, emit); break;
    case Kind::F32: scanFloats<float>(m, d, nPos, stop, emit); break;
    case Kind::F64: scanFloats<double>(m, d, nPos, stop, emit); break;
    default: break;
  }
}

// Byte sequences: memchr (vectorized in libc) on the rarest-looking fixed byte, then a full compare.
template <class Emit>
void scanSequence(const Matcher& m, const uint8_t* d, size_t got, Emit emit) {
  if (got < m.len) return;
  const Pattern& p = m.pat;
  size_t k = p.bytes.size();
  for (size_t i = 0; i < p.bytes.size(); ++i) {
    if (!p.mask[i]) continue;
    if (k == p.bytes.size()) k = i;
    if (p.bytes[i] != 0x00 && p.bytes[i] != 0xFF) { k = i; break; }
  }
  const uint8_t anchor = p.bytes[k];
  const size_t lastAnchor = std::min(kChunk - 1, got - m.len) + k;
  size_t i = k;
  while (i <= lastAnchor) {
    const void* f = std::memchr(d + i, anchor, lastAnchor - i + 1);
    if (!f) break;
    const size_t at = static_cast<size_t>(static_cast<const uint8_t*>(f) - d);
    const size_t s = at - k;
    if (s % m.step == 0 && matchPattern(d + s, p)) emit(s);
    i = at + 1;
  }
}

void cmdScan(std::istringstream& is) {
  std::string type;
  is >> type;
  if (type == "fuzzy") { cmdFuzzyStart(is); return; }
  gFuzzy.reset();
  std::vector<Matcher> matchers;
  std::string err;
  if (!buildMatchers(type, is, matchers, err)) { reply(err); return; }
  if (!requireAttached()) return;
  bool ok = false;
  std::vector<Region> regions = readMaps(gPid, ok);
  if (!ok) { reply("ERR cannot read maps"); return; }

  gHits.clear();
  gPatterns.clear();
  gTruncated = false;
  size_t maxLen = 0;
  for (const Matcher& m : matchers) {
    maxLen = std::max(maxLen, m.len);
    if (isSeq(m.kind)) gPatterns[m.kind] = m.pat;
  }
  uint64_t total = 0;
  const std::vector<Chunk> chunks = chunksOf(regions, total);
  Progress pg;
  pg.total = total;
  Shared sh;
  std::vector<std::vector<Hit>> perChunk(chunks.size());
  std::vector<std::vector<uint8_t>> bufs(gThreads);
  const auto t0 = Clock::now();

  parallelFor(chunks.size(), pg, [&](size_t ci, size_t t) {
    const Chunk& c = chunks[ci];
    const uint64_t span = std::min<uint64_t>(kChunk, c.end - c.pos);
    if (!sh.stop.load(std::memory_order_relaxed)) {
      std::vector<uint8_t>& buf = bufs[t];
      if (buf.empty()) buf.resize(kChunk + kMaxPattern);
      const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + maxLen - 1, c.end - c.pos));
      const ssize_t g = pread(gFd, buf.data(), want, static_cast<off_t>(c.pos));
      if (g > 0) {
        const size_t got = static_cast<size_t>(g);
        const uint8_t* d = buf.data();
        std::vector<Hit>& out = perChunk[ci];
        uint32_t since = 0;
        auto push = [&](const Hit& h) {
          out.push_back(h);
          if (++since == 4096) {
            since = 0;
            if (sh.total.fetch_add(4096) + 4096 >= kMaxHits) sh.stop.store(true);
          }
        };
        for (const Matcher& m : matchers) {
          if (isSeq(m.kind)) {
            scanSequence(m, d, got, [&](size_t s) {
              push({c.pos + s, fnv1a(d + s, m.len), static_cast<uint16_t>(m.len), m.kind});
            });
          } else {
            scanNumeric(m, d, got, sh.stop, [&](size_t off) {
              const uint64_t v = loadValue(m.kind, d + off);
              if (isFloatKind(m.kind) && !matchTarget(m.kind, v, m.target)) return;
              push({c.pos + off, v, static_cast<uint16_t>(m.len), m.kind});
            });
          }
        }
        sh.total.fetch_add(since);
        if (matchers.size() > 1)
          std::sort(out.begin(), out.end(), [](const Hit& a, const Hit& b) { return a.addr != b.addr ? a.addr < b.addr : a.kind < b.kind; });
      }
    }
    pg.done.fetch_add(span);
  });

  for (std::vector<Hit>& v : perChunk) {
    if (v.empty()) continue;
    const size_t room = kMaxHits > gHits.size() ? kMaxHits - gHits.size() : 0;
    if (v.size() > room) { v.resize(room); gTruncated = true; }
    gHits.insert(gHits.end(), v.begin(), v.end());
  }
  if (sh.stop.load()) gTruncated = true;
  std::vector<std::vector<Hit>>().swap(perChunk);
  replyInfo(total, t0);
  reply("OK " + std::to_string(gHits.size()) + (gTruncated ? " truncated" : ""));
}

enum class Mode { Eq, Changed, Unchanged, Inc, Dec, IncBy, DecBy };

bool parseMode(const std::string& m, Mode& out) {
  static const std::pair<const char*, Mode> t[] = {{"eq", Mode::Eq},   {"changed", Mode::Changed}, {"unchanged", Mode::Unchanged},
                                                   {"inc", Mode::Inc}, {"dec", Mode::Dec},         {"incby", Mode::IncBy},
                                                   {"decby", Mode::DecBy}};
  for (const auto& [n, v] : t)
    if (m == n) { out = v; return true; }
  return false;
}

// Builds what [mode] compares against for one kind. false: the value is missing or not valid for that kind.
bool makeTarget(Kind k, Mode mode, const std::string& vs, NumTarget& t) {
  if (mode == Mode::Eq) return parseTarget(k, vs, t);
  if (mode == Mode::IncBy || mode == Mode::DecBy) return parseDelta(k, vs, t);
  t = NumTarget{};
  return true;
}

// Does a numeric value pass [mode]? cur = value now, prev = value at the previous scan step.
bool numberPasses(Kind k, Mode mode, const NumTarget& t, uint64_t cur, uint64_t prev) {
  if (mode == Mode::Eq) return matchTarget(k, cur, t);
  if (mode == Mode::IncBy) return matchDelta(k, cur, prev, t, +1);
  if (mode == Mode::DecBy) return matchDelta(k, cur, prev, t, -1);
  int c = compareValues(k, cur, prev);
  if (c == 2) return false;
  if (mode == Mode::Changed) return c != 0;
  if (mode == Mode::Unchanged) return c == 0;
  return mode == Mode::Inc ? c == 1 : c == -1;
}

// Integer version of numberPasses with the type known at compile time (no per-value switch on the kind).
template <class T>
inline bool passInt(Mode mode, const NumTarget& t, T cur, T prev) {
  switch (mode) {
    case Mode::Eq: return t.range ? (cur >= static_cast<T>(t.lo) && cur <= static_cast<T>(t.hi)) : cur == static_cast<T>(t.lo);
    case Mode::Changed: return cur != prev;
    case Mode::Unchanged: return cur == prev;
    case Mode::Inc: return cur > prev;
    case Mode::Dec: return cur < prev;
    case Mode::IncBy: case Mode::DecBy: {
      int64_t diff = 0;
      const int64_t c = cur, p = prev;
      const bool bad = mode == Mode::IncBy ? __builtin_sub_overflow(c, p, &diff) : __builtin_sub_overflow(p, c, &diff);
      return !bad && diff == t.deltaInt;
    }
  }
  return false;
}

// ---- fuzzy search: unknown initial value ----
// A snapshot of every candidate region lives in an unlinked temp file (same layout as the process), and one bit per
// aligned position marks the candidates still alive. NEXT re-reads only chunks that still hold candidates.
int openTempFile() {
  std::vector<std::string> dirs;
  if (const char* e = getenv("MEMEDIT_TMP")) dirs.push_back(e);
  dirs.push_back("/data/local/tmp");
  dirs.push_back("/tmp");
  for (const std::string& d : dirs) {
    std::string path = d + "/.memedit_snap_XXXXXX";
    std::vector<char> buf(path.begin(), path.end());
    buf.push_back(0);
    int fd = mkstemp(buf.data());
    if (fd < 0) continue;
    unlink(buf.data());  // the file disappears with the process, also after a crash
    return fd;
  }
  return -1;
}

uint64_t countBits(const std::vector<uint64_t>& v) {
  uint64_t n = 0;
  for (uint64_t w : v) n += static_cast<uint64_t>(__builtin_popcountll(w));
  return n;
}

void setBitRange(std::vector<uint64_t>& bits, uint64_t b0, uint64_t n) {
  uint64_t b = b0;
  const uint64_t e = b0 + n;
  while (b < e) {
    if ((b & 63) == 0 && e - b >= 64) { bits[b >> 6] = ~0ull; b += 64; }
    else { bits[b >> 6] |= 1ull << (b & 63); ++b; }
  }
}

struct FuzzyTask { size_t region; uint64_t pos; };

std::vector<FuzzyTask> fuzzyTasks(const Fuzzy& fz) {
  std::vector<FuzzyTask> out;
  for (size_t i = 0; i < fz.regions.size(); ++i)
    for (uint64_t pos = fz.regions[i].start; pos < fz.regions[i].end; pos += kChunk) out.push_back({i, pos});
  return out;
}

void cmdFuzzyStart(std::istringstream& is) {
  std::string ks;
  is >> ks;
  Kind k;
  if (!parseKind(ks, k) || isSeq(k) || k == Kind::Xor) { reply(kScanUsage); return; }
  if (!requireAttached()) return;
  bool ok = false;
  std::vector<Region> regions = readMaps(gPid, ok);
  if (!ok) { reply("ERR cannot read maps"); return; }

  gHits.clear();
  gPatterns.clear();
  gTruncated = false;
  gFuzzy.reset();
  auto fz = std::make_unique<Fuzzy>();
  fz->kind = k;
  fz->len = numericSize(k);
  fz->step = scanStep(k);
  uint64_t total = 0, bitmapBytes = 0;
  for (const Region& r : regions) {
    if (!scannable(r)) continue;
    uint64_t size = r.end - r.start;
    total += size;
    bitmapBytes += (size / fz->step + 63) / 64 * 8;
  }
  if (total == 0) { reply("ERR no memory in the selected ranges"); return; }
  if (total > kMaxSnapshotBytes || bitmapBytes > kMaxBitmapBytes) {
    reply("ERR too much memory for a fuzzy search with this type; select fewer ranges or a bigger type");
    return;
  }
  fz->fd = openTempFile();
  if (fz->fd < 0) { reply(std::string("ERR cannot create snapshot file: ") + strerror(errno)); return; }
  if (ftruncate(fz->fd, static_cast<off_t>(total)) != 0) { reply(std::string("ERR snapshot file: ") + strerror(errno)); return; }
  uint64_t fileOff = 0;
  for (const Region& r : regions) {
    if (!scannable(r)) continue;
    fz->regions.push_back({r.start, r.end, fileOff, std::vector<uint64_t>((r.end - r.start) / fz->step / 64 + 1, 0)});
    fileOff += r.end - r.start;
  }

  const std::vector<FuzzyTask> tasks = fuzzyTasks(*fz);
  Progress pg;
  pg.total = total;
  std::atomic<int> failed{0};
  std::vector<std::vector<uint8_t>> bufs(gThreads);
  const auto t0 = Clock::now();
  parallelFor(tasks.size(), pg, [&](size_t ti, size_t t) {
    FuzzyRegion& fr = fz->regions[tasks[ti].region];
    const uint64_t pos = tasks[ti].pos;
    const uint64_t span = std::min<uint64_t>(kChunk, fr.end - pos);
    std::vector<uint8_t>& buf = bufs[t];
    if (buf.empty()) buf.resize(kChunk + kMaxPattern);
    const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + fz->len - 1, fr.end - pos));
    const ssize_t g = pread(gFd, buf.data(), want, static_cast<off_t>(pos));
    if (g > 0) {
      const size_t got = static_cast<size_t>(g);
      const size_t keep = std::min(got, kChunk);
      if (pwrite(fz->fd, buf.data(), keep, static_cast<off_t>(fr.fileOff + (pos - fr.start))) != static_cast<ssize_t>(keep)) {
        failed.store(errno ? errno : EIO);
      } else if (got >= fz->len) {
        const uint64_t np = std::min<uint64_t>(kChunk / fz->step, (got - fz->len) / fz->step + 1);
        setBitRange(fr.bits, (pos - fr.start) / fz->step, np);
      }
    }
    pg.done.fetch_add(span);
  });
  if (failed.load()) { reply(std::string("ERR snapshot write: ") + strerror(failed.load())); return; }
  for (const FuzzyRegion& fr : fz->regions) fz->count += countBits(fr.bits);
  gFuzzy = std::move(fz);
  replyInfo(total, t0);
  reply("OK " + std::to_string(gFuzzy->count) + " fuzzy");
}

void cmdFuzzyNext(Mode mode, const std::string& vs) {
  Fuzzy& fz = *gFuzzy;
  NumTarget target;
  if (!makeTarget(fz.kind, mode, vs, target)) { reply("ERR usage: NEXT " + std::string(mode == Mode::Eq ? "eq <value|lo~hi>" : "incby|decby <value>")); return; }
  const std::vector<FuzzyTask> tasks = fuzzyTasks(fz);
  Progress pg;
  for (const FuzzyRegion& fr : fz.regions) pg.total += fr.end - fr.start;
  std::vector<std::vector<Hit>> perTask(tasks.size());
  std::atomic<uint64_t> alive{0}, collected{0};
  std::atomic<bool> overflow{false};
  std::atomic<int> failed{0};
  std::vector<std::vector<uint8_t>> liveBuf(gThreads), oldBuf(gThreads);
  const auto t0 = Clock::now();

  parallelFor(tasks.size(), pg, [&](size_t ti, size_t t) {
    FuzzyRegion& fr = fz.regions[tasks[ti].region];
    const uint64_t pos = tasks[ti].pos;
    const uint64_t span = std::min<uint64_t>(kChunk, fr.end - pos);
    const size_t wordsPerChunk = kChunk / fz.step / 64;
    const size_t w0 = static_cast<size_t>((pos - fr.start) / kChunk * wordsPerChunk);
    const size_t w1 = std::min(fr.bits.size(), w0 + wordsPerChunk);
    bool any = false;
    for (size_t w = w0; w < w1 && !any; ++w) any = fr.bits[w] != 0;
    if (any) {  // chunks without a live candidate are not read at all
      std::vector<uint8_t>& live = liveBuf[t];
      std::vector<uint8_t>& old = oldBuf[t];
      if (live.empty()) { live.resize(kChunk + kMaxPattern); old.resize(kChunk + kMaxPattern); }
      const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + fz.len - 1, fr.end - pos));
      const ssize_t g = pread(gFd, live.data(), want, static_cast<off_t>(pos));
      size_t got = g > 0 ? static_cast<size_t>(g) : 0;
      const ssize_t og = got ? pread(fz.fd, old.data(), got, static_cast<off_t>(fr.fileOff + (pos - fr.start))) : -1;
      if (og != static_cast<ssize_t>(got)) got = 0;  // unreadable now or snapshot unavailable: drop the chunk's candidates
      std::vector<Hit>& out = perTask[ti];
      uint64_t aliveHere = 0;
      // eval(i, cur) decides for the candidate at byte offset i of the chunk and returns its current raw value in cur.
      auto sweep = [&](auto eval) {
        for (size_t w = w0; w < w1; ++w) {
          uint64_t word = fr.bits[w], keepBits = 0;
          while (word) {
            const unsigned b = static_cast<unsigned>(__builtin_ctzll(word));
            word &= word - 1;
            const size_t i = (w * 64 + b) * fz.step - static_cast<size_t>(pos - fr.start);
            if (i + fz.len > got) continue;
            uint64_t cur = 0;
            if (!eval(i, cur)) continue;
            keepBits |= 1ull << b;
            ++aliveHere;
            if (overflow.load(std::memory_order_relaxed) || collected.load(std::memory_order_relaxed) + out.size() >= kMaxHits)
              overflow.store(true);
            else
              out.push_back({pos + i, cur, static_cast<uint16_t>(fz.len), fz.kind});
          }
          fr.bits[w] = keepBits;
        }
      };
      auto typed = [&](auto tag) {
        using T = decltype(tag);
        using U = std::make_unsigned_t<T>;
        sweep([&](size_t i, uint64_t& cur) {
          T c, p;
          std::memcpy(&c, live.data() + i, sizeof c);
          std::memcpy(&p, old.data() + i, sizeof p);
          cur = static_cast<uint64_t>(static_cast<U>(c));
          return passInt<T>(mode, target, c, p);
        });
      };
      switch (fz.kind) {
        case Kind::I8: typed(int8_t{}); break;
        case Kind::I16: typed(int16_t{}); break;
        case Kind::I32: typed(int32_t{}); break;
        case Kind::I64: typed(int64_t{}); break;
        default:  // floats keep the tolerance rules of numberPasses
          sweep([&](size_t i, uint64_t& cur) {
            cur = loadValue(fz.kind, live.data() + i);
            return numberPasses(fz.kind, mode, target, cur, loadValue(fz.kind, old.data() + i));
          });
      }
      alive.fetch_add(aliveHere);
      collected.fetch_add(out.size());
      const size_t keep = std::min(got, kChunk);
      if (keep && pwrite(fz.fd, live.data(), keep, static_cast<off_t>(fr.fileOff + (pos - fr.start))) != static_cast<ssize_t>(keep))
        failed.store(errno ? errno : EIO);
    }
    pg.done.fetch_add(span);
  });

  if (failed.load()) {
    reply(std::string("ERR snapshot write: ") + strerror(failed.load()));
    gFuzzy.reset();  // bitmap and snapshot no longer agree
    return;
  }
  fz.count = alive.load();
  replyInfo(pg.total, t0);
  if (!overflow.load() && fz.count <= kMaxHits) {
    gHits.clear();
    gHits.reserve(fz.count);
    for (std::vector<Hit>& v : perTask) gHits.insert(gHits.end(), v.begin(), v.end());
    gFuzzy.reset();
    reply("OK " + std::to_string(gHits.size()));
  } else {
    reply("OK " + std::to_string(fz.count) + " fuzzy");
  }
}

// ---- NEXT on a hit list ----
std::atomic<bool> gNoPvm{false};
constexpr size_t kReadBatch = 512;  // hits per process_vm_readv call (IOV_MAX is 1024)

// Reads hs[0..n) into buf (each hit's bytes at buf + off[i]) and sets ok[i]. One process_vm_readv covers the whole
// batch; if it fails or is cut short, every hit is read on its own with pread, so the result is the same either way.
void readBatch(const Hit* hs, size_t n, uint8_t* buf, const size_t* off, bool* ok) {
  if (!gNoPvm.load(std::memory_order_relaxed) && n > 1) {
    iovec local[kReadBatch], remote[kReadBatch];
    size_t total = 0;
    for (size_t i = 0; i < n; ++i) {
      local[i] = {buf + off[i], hs[i].len};
      remote[i] = {reinterpret_cast<void*>(static_cast<uintptr_t>(hs[i].addr)), hs[i].len};
      total += hs[i].len;
    }
    const ssize_t r = process_vm_readv(gPid, local, n, remote, n, 0);
    if (r == static_cast<ssize_t>(total)) {
      for (size_t i = 0; i < n; ++i) ok[i] = true;
      return;
    }
    if (r < 0 && (errno == ENOSYS || errno == EPERM)) gNoPvm.store(true);
  }
  for (size_t i = 0; i < n; ++i)
    ok[i] = hs[i].len != 0 && hs[i].len <= kMaxPattern && readBytes(hs[i].addr, buf + off[i], hs[i].len);
}

// NEXT eq <value|lo~hi> | changed | unchanged | inc | dec | incby <v> | decby <v>
// Numbers: eq compares with the typed value in each hit's own type. Sequences: eq re-checks the original pattern
// (no value needed), changed/unchanged compare a hash of the bytes, the other modes are rejected.
// After SCAN fuzzy the first NEXT calls compare against the snapshot; the list appears once the candidates fit in memory.
void cmdNext(std::istringstream& is) {
  std::string ms, vs;
  is >> ms >> vs;
  if (!requireAttached()) return;
  Mode mode;
  if (!parseMode(ms, mode)) { reply("ERR unknown mode (eq|changed|unchanged|inc|dec|incby|decby)"); return; }
  if (gFuzzy) { cmdFuzzyNext(mode, vs); return; }
  bool hasSeq = false, hasNum = false;
  for (const Hit& h : gHits) (isSeq(h.kind) ? hasSeq : hasNum) = true;
  if (hasSeq && (mode == Mode::Inc || mode == Mode::Dec || mode == Mode::IncBy || mode == Mode::DecBy)) {
    reply("ERR inc/dec is not supported for text/hex/instruction hits");
    return;
  }
  if (hasNum && (mode == Mode::Eq || mode == Mode::IncBy || mode == Mode::DecBy) && vs.empty()) {
    reply("ERR usage: NEXT " + std::string(mode == Mode::Eq ? "eq <value|lo~hi>" : "incby|decby <value>"));
    return;
  }

  std::array<uint8_t, kKindCount> parsed{};  // 1 = ok, 2 = value invalid for this kind (those hits are dropped)
  std::array<NumTarget, kKindCount> target{};
  for (size_t ki = 0; ki < kKindCount; ++ki)
    if (!isSeq(static_cast<Kind>(ki))) parsed[ki] = makeTarget(static_cast<Kind>(ki), mode, vs, target[ki]) ? 1 : 2;

  const size_t n = gHits.size();
  constexpr size_t kTaskHits = 4096;
  const size_t tasks = (n + kTaskHits - 1) / kTaskHits;
  std::vector<std::vector<Hit>> perTask(tasks);
  std::vector<std::vector<uint8_t>> bufs(gThreads);
  Progress pg;
  pg.total = n;
  const auto t0 = Clock::now();

  parallelFor(tasks, pg, [&](size_t ti, size_t t) {
    const size_t b0 = ti * kTaskHits, e0 = std::min(n, b0 + kTaskHits);
    std::vector<uint8_t>& buf = bufs[t];
    if (buf.empty()) buf.resize(kReadBatch * kMaxPattern);
    std::vector<Hit>& kept = perTask[ti];
    size_t off[kReadBatch];
    bool ok[kReadBatch];
    for (size_t b = b0; b < e0; b += kReadBatch) {
      const size_t cnt = std::min(kReadBatch, e0 - b);
      size_t o = 0;
      for (size_t j = 0; j < cnt; ++j) { off[j] = o; o += gHits[b + j].len; }
      readBatch(&gHits[b], cnt, buf.data(), off, ok);
      for (size_t j = 0; j < cnt; ++j) {
        if (!ok[j]) continue;  // unreadable now: drop
        const Hit& h = gHits[b + j];
        const uint8_t* raw = buf.data() + off[j];
        const uint64_t cur = isSeq(h.kind) ? fnv1a(raw, h.len) : loadValue(h.kind, raw);
        bool match = false;
        if (isSeq(h.kind)) {
          if (mode == Mode::Eq) {
            auto it = gPatterns.find(h.kind);
            match = it != gPatterns.end() && it->second.bytes.size() == h.len && matchPattern(raw, it->second);
          } else {
            match = (cur == h.prev) == (mode == Mode::Unchanged);
          }
        } else {
          const size_t ki = static_cast<size_t>(h.kind);
          if (parsed[ki] != 1) continue;
          match = numberPasses(h.kind, mode, target[ki], cur, h.prev);
        }
        if (match) kept.push_back({h.addr, cur, h.len, h.kind});
      }
    }
    pg.done.fetch_add(e0 - b0);
  });

  std::vector<Hit> result;
  size_t keptTotal = 0;
  for (const auto& v : perTask) keptTotal += v.size();
  result.reserve(keptTotal);
  for (const auto& v : perTask) result.insert(result.end(), v.begin(), v.end());
  gHits.swap(result);
  replyInfo(static_cast<uint64_t>(n), t0);
  reply("OK " + std::to_string(gHits.size()));
}

// H <hexaddr> <kind> <F|U> <value>   (value is the rest of the line; sequences are "HEX|preview")
std::string hitLine(const Hit& h) {
  uint8_t raw[kMaxPattern];
  uint64_t cur = 0;
  std::string value = "?";
  if (readHit(h, cur, raw)) value = isSeq(h.kind) ? formatSequence(h.kind, raw, h.len) : formatValue(h.kind, cur);
  bool fz;
  {
    std::lock_guard<std::mutex> lk(gMx);
    fz = gFrozen.count(h.addr) != 0;
  }
  std::string line = "H ";
  char a[32];
  snprintf(a, sizeof a, "%llx", static_cast<unsigned long long>(h.addr));
  line += a;
  line += ' ';
  line += kindName(h.kind);
  line += fz ? " F " : " U ";
  line += value;
  return line;
}

void cmdList(std::istringstream& is) {
  size_t start = 0, count = 0;
  is >> start >> count;
  if (!requireAttached()) return;
  if (gFuzzy) { reply("ERR still fuzzy: " + std::to_string(gFuzzy->count) + " candidates, keep filtering with Next"); return; }
  count = std::min<size_t>(count, 500);
  size_t end = std::min(gHits.size(), start + count);
  for (size_t i = start; i < end; ++i) reply(hitLine(gHits[i]));
  reply("OK " + std::to_string(gHits.size()));
}

bool parseAddr(const std::string& s, uint64_t& a) {
  if (s.empty()) return false;
  char* end = nullptr;
  errno = 0;
  unsigned long long v = strtoull(s.c_str(), &end, 16);
  if (errno || *end || v >= kMaxUserAddr) return false;
  a = v;
  return true;
}

// WRITE|FREEZE <hexaddr> <kind> <value | hexbytes>   (sequences take plain hex bytes, no wildcards)
void cmdWriteOrFreeze(std::istringstream& is, bool freeze) {
  std::string as, ks, vs;
  is >> as >> ks >> vs;
  const char* usage = freeze ? "ERR usage: FREEZE <hexaddr> <kind> <value|hexbytes>" : "ERR usage: WRITE <hexaddr> <kind> <value|hexbytes>";
  uint64_t addr = 0, bits = 0;
  Kind k;
  if (!parseAddr(as, addr) || !parseKind(ks, k)) { reply(usage); return; }
  std::vector<uint8_t> bytes;
  size_t len;
  if (isSeq(k)) {
    Pattern p;
    if (!parseHexPattern(vs, false, p) || !validSeqLength(k, p.bytes.size())) { reply(usage); return; }
    bytes = std::move(p.bytes);
    len = bytes.size();
  } else {
    if (!parseValue(k, vs, bits)) { reply(usage); return; }
    len = numericSize(k);
  }
  if (!requireAttached()) return;
  if (!rangeWritable(addr, len)) { reply("ERR address not in a writable mapping"); return; }
  if (!applyValue(k, addr, bits, bytes)) { reply(std::string("ERR write failed: ") + strerror(errno)); return; }
  if (freeze) {
    std::lock_guard<std::mutex> lk(gMx);
    gFrozen[addr] = {k, bits, std::move(bytes)};
  }
  reply("OK");
}

// READ <hexaddr> <kind> [len]: current value of any address as an H line (len only for byte-sequence kinds, default 16).
void cmdRead(std::istringstream& is) {
  std::string as, ks;
  size_t len = 0;
  is >> as >> ks >> len;
  uint64_t addr = 0;
  Kind k;
  if (!parseAddr(as, addr) || !parseKind(ks, k)) { reply("ERR usage: READ <hexaddr> <kind> [len]"); return; }
  if (isSeq(k)) {
    if (len == 0) len = 16;
    if (!validSeqLength(k, len)) { reply("ERR bad length for this type"); return; }
  } else {
    len = numericSize(k);
  }
  if (!requireAttached()) return;
  reply(hitLine({addr, 0, static_cast<uint16_t>(len), k}));
  reply("OK");
}

// RANGES                -> OK <current tokens>
// RANGES <t,t,...>      -> select ranges; RANGES all | RANGES default
bool parseRanges(const std::string& s, uint32_t& mask) {
  if (s == "all") { mask = kAllMask; return true; }
  if (s == "default") { mask = kDefaultMask; return true; }
  uint32_t m = 0;
  size_t i = 0;
  while (i <= s.size()) {
    size_t j = s.find(',', i);
    if (j == std::string::npos) j = s.size();
    std::string tok = s.substr(i, j - i);
    bool found = false;
    for (const ClsName& c : kClsNames)
      if (tok == c.tok) { m |= c.bit; found = true; }
    if (!found) return false;
    i = j + 1;
  }
  mask = m;
  return m != 0;
}

std::string rangeTokens(uint32_t mask) {
  std::string out;
  for (const ClsName& c : kClsNames)
    if (mask & c.bit) { if (!out.empty()) out += ','; out += c.tok; }
  return out;
}

void cmdRanges(std::istringstream& is) {
  std::string arg;
  is >> arg;
  if (!arg.empty()) {
    uint32_t m = 0;
    if (!parseRanges(arg, m)) { reply("ERR usage: RANGES [all|default|Ch,Ca,Cd,Cb,Jh,J,A,As,S,V,Xa,Xs,O,Sy]"); return; }
    gRangeMask = m;
  }
  reply("OK " + rangeTokens(gRangeMask));
}

// THREADS [n]: worker threads for SCAN / NEXT (1-16). Without n it reports the current value.
void cmdThreads(std::istringstream& is) {
  long n = 0;
  if (is >> n) {
    if (n < 1 || n > 16) { reply("ERR usage: THREADS <1-16>"); return; }
    gThreads = static_cast<size_t>(n);
  }
  reply("OK " + std::to_string(gThreads));
}

// REGIONS: G <token> <regions> <bytes> <selected 0|1> per class present in the attached process.
void cmdRegions() {
  if (!requireAttached()) return;
  bool ok = false;
  std::vector<Region> regions = readMaps(gPid, ok);
  if (!ok) { reply("ERR cannot read maps"); return; }
  for (const ClsName& c : kClsNames) {
    uint64_t n = 0, bytes = 0;
    for (const Region& r : regions)
      if (r.cls == c.bit) { ++n; bytes += r.end - r.start; }
    reply(std::string("G ") + c.tok + " " + std::to_string(n) + " " + std::to_string(bytes) + (gRangeMask & c.bit ? " 1" : " 0"));
  }
  reply("OK");
}

void cmdUnfreeze(std::istringstream& is) {
  std::string as;
  is >> as;
  uint64_t addr = 0;
  if (!parseAddr(as, addr)) { reply("ERR usage: UNFREEZE <hexaddr>"); return; }
  std::lock_guard<std::mutex> lk(gMx);
  gFrozen.erase(addr);
  reply("OK");
}

#include "speed.h"

}  // namespace

int main() {
  signal(SIGPIPE, SIG_IGN);
  std::thread freezer(freezeLoop);
  std::string ln;
  while (std::getline(std::cin, ln)) {
    std::istringstream is(ln);
    std::string cmd;
    is >> cmd;
    if (cmd.empty()) continue;
    if (cmd == "QUIT") break;
    else if (cmd == "PING") cmdPing();
    else if (cmd == "FIND") cmdFind(is);
    else if (cmd == "PROCS") cmdProcs();
    else if (cmd == "ATTACH") cmdAttach(is);
    else if (cmd == "SCAN") cmdScan(is);
    else if (cmd == "NEXT") cmdNext(is);
    else if (cmd == "LIST") cmdList(is);
    else if (cmd == "COUNT") reply("OK " + std::to_string(gFuzzy ? gFuzzy->count : gHits.size()) + (gFuzzy ? " fuzzy" : ""));
    else if (cmd == "RESET") { gHits.clear(); gPatterns.clear(); gFuzzy.reset(); reply("OK"); }
    else if (cmd == "READ") cmdRead(is);
    else if (cmd == "RANGES") cmdRanges(is);
    else if (cmd == "REGIONS") cmdRegions();
    else if (cmd == "THREADS") cmdThreads(is);
    else if (cmd == "SPEED") cmdSpeedOrJump(is, false);
    else if (cmd == "JUMP") cmdSpeedOrJump(is, true);
    else if (cmd == "TIMERS") cmdTimers();
    else if (cmd == "WRITE") cmdWriteOrFreeze(is, false);
    else if (cmd == "FREEZE") cmdWriteOrFreeze(is, true);
    else if (cmd == "UNFREEZE") cmdUnfreeze(is);
    else if (cmd == "UNFREEZEALL") { std::lock_guard<std::mutex> lk(gMx); gFrozen.clear(); reply("OK"); }
    else reply("ERR unknown command: " + cmd);
  }
  gQuit = true;
  freezer.join();
  detach();
  return 0;
}

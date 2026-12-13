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
#include <fcntl.h>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t kChunk = 1u << 20;          // read granularity, multiple of 8
constexpr size_t kMaxPattern = 256;          // longest byte pattern (text, hex, instruction)
constexpr size_t kMaxHits = 3'000'000;       // memory cap: 24 bytes per hit
constexpr uint64_t kMaxUserAddr = 1ull << 62; // keeps addresses valid as signed off_t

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

struct Region {
  uint64_t start = 0, end = 0;
  bool r = false, w = false, priv = false;
  std::string path;
};

bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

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
    rg.priv = perms[3] == 'p';
    rg.path = line + n;
    while (!rg.path.empty() && (rg.path.back() == '\n' || rg.path.back() == ' ')) rg.path.pop_back();
    if (rg.end > rg.start && rg.end < kMaxUserAddr) out.push_back(std::move(rg));
  }
  fclose(f);
  return out;
}

// Scan filter: private read-write mappings, excluding device, system image and kernel-provided areas.
bool scannable(const Region& r) {
  if (!r.r || !r.w || !r.priv) return false;
  static const char* skip[] = {"/dev/", "/system", "/vendor", "/apex", "/product", "/odm", "/dmabuf",
                               "[vvar", "[vdso", "[vsyscall"};
  for (const char* s : skip)
    if (startsWith(r.path, s)) return false;
  return true;
}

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
    if (r.r && r.w && addr >= r.start && addr + len <= r.end) return true;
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
  uint64_t target;  // numbers only
  Pattern pat;      // sequences only
};

Matcher numericMatcher(Kind k, uint64_t bits) { return {k, numericSize(k), scanStep(k), bits, {}}; }

bool sequenceMatcher(Kind k, const std::string& hex, Matcher& m) {
  Pattern p;
  if (!parseHexPattern(hex, k == Kind::Hex, p) || !validSeqLength(k, p.bytes.size())) return false;
  m = {k, p.bytes.size(), scanStep(k), 0, std::move(p)};
  return true;
}

// SCAN <type> <arg...>   numbers: auto|i8|i16|i32|i64|f32|f64|xor <value>
//                        sequences: utf8|utf16|hex|arm32|thumb|arm64 <hexbytes>   (hex also takes ?? wildcards)
//                        textall <utf8hex> <utf16hex>: the same text in both encodings
const char* kScanUsage =
    "ERR usage: SCAN <auto|i8|i16|i32|i64|f32|f64|xor> <value> | SCAN <utf8|utf16|hex|arm32|thumb|arm64> <hexbytes> | "
    "SCAN textall <utf8hex> <utf16hex>";

bool buildMatchers(const std::string& type, std::istringstream& is, std::vector<Matcher>& out, std::string& err) {
  err = kScanUsage;
  if (type == "auto") {
    std::string vs;
    is >> vs;
    for (Kind k : {Kind::I32, Kind::F32, Kind::F64, Kind::I64, Kind::I16, Kind::I8}) {
      uint64_t bits = 0;
      if (parseValue(k, vs, bits)) out.push_back(numericMatcher(k, bits));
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
  uint64_t bits = 0;
  if (!parseValue(k, arg, bits)) return false;
  out.push_back(numericMatcher(k, bits));
  return true;
}

void cmdScan(std::istringstream& is) {
  std::string type;
  is >> type;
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
  std::vector<uint8_t> buf(kChunk + kMaxPattern);

  for (const Region& r : regions) {
    if (!scannable(r)) continue;
    for (uint64_t pos = r.start; pos < r.end && !gTruncated; pos += kChunk) {
      size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + maxLen - 1, r.end - pos));
      ssize_t gotSigned = pread(gFd, buf.data(), want, static_cast<off_t>(pos));
      if (gotSigned <= 0) continue;
      const size_t got = static_cast<size_t>(gotSigned);
      for (const Matcher& m : matchers) {
        if (got < m.len) continue;
        for (size_t i = 0; i < kChunk && i + m.len <= got; i += m.step) {
          const uint8_t* d = buf.data() + i;
          uint64_t prev = 0;
          bool hit;
          if (isSeq(m.kind)) {
            hit = matchPattern(d, m.pat);
            if (hit) prev = fnv1a(d, m.len);
          } else {
            prev = loadValue(m.kind, d);
            hit = compareValues(m.kind, prev, m.target) == 0;
          }
          if (!hit) continue;
          if (gHits.size() >= kMaxHits) { gTruncated = true; break; }
          gHits.push_back({pos + i, prev, static_cast<uint16_t>(m.len), m.kind});
        }
        if (gTruncated) break;
      }
    }
  }
  reply("OK " + std::to_string(gHits.size()) + (gTruncated ? " truncated" : ""));
}

// NEXT eq [value] | changed | unchanged | inc | dec
// Numbers: eq compares with the typed value in each hit's own type. Sequences: eq re-checks the original pattern
// (no value needed), changed/unchanged compare a hash of the bytes, inc/dec are rejected.
void cmdNext(std::istringstream& is) {
  std::string mode, vs;
  is >> mode >> vs;
  if (!requireAttached()) return;
  const bool eq = mode == "eq";
  if (!eq && mode != "changed" && mode != "unchanged" && mode != "inc" && mode != "dec") {
    reply("ERR unknown mode (eq|changed|unchanged|inc|dec)");
    return;
  }
  bool hasSeq = false, hasNum = false;
  for (const Hit& h : gHits) (isSeq(h.kind) ? hasSeq : hasNum) = true;
  if ((mode == "inc" || mode == "dec") && hasSeq) { reply("ERR inc/dec is not supported for text/hex/instruction hits"); return; }
  if (eq && hasNum && vs.empty()) { reply("ERR usage: NEXT eq <value>"); return; }

  std::array<uint8_t, kKindCount> parsed{};  // 0 = not parsed yet, 1 = ok, 2 = value invalid for this kind
  std::array<uint64_t, kKindCount> target{};
  uint8_t raw[kMaxPattern];
  std::vector<Hit> kept;
  kept.reserve(gHits.size() / 4 + 16);
  for (const Hit& h : gHits) {
    uint64_t cur = 0;
    if (!readHit(h, cur, raw)) continue;  // unreadable now: drop
    bool match = false;
    if (isSeq(h.kind)) {
      if (eq) {
        auto it = gPatterns.find(h.kind);
        match = it != gPatterns.end() && it->second.bytes.size() == h.len && matchPattern(raw, it->second);
      } else {
        match = (cur == h.prev) == (mode == "unchanged");
      }
    } else if (eq) {
      const size_t ki = static_cast<size_t>(h.kind);
      if (parsed[ki] == 0) parsed[ki] = parseValue(h.kind, vs, target[ki]) ? 1 : 2;
      if (parsed[ki] != 1) continue;
      match = compareValues(h.kind, cur, target[ki]) == 0;
    } else {
      int c = compareValues(h.kind, cur, h.prev);
      if (c == 2) continue;
      if (mode == "changed") match = c != 0;
      else if (mode == "unchanged") match = c == 0;
      else if (mode == "inc") match = c == 1;
      else match = c == -1;
    }
    if (match) kept.push_back({h.addr, cur, h.len, h.kind});
  }
  gHits.swap(kept);
  reply("OK " + std::to_string(gHits.size()));
}

// H <hexaddr> <kind> <F|U> <value>   (value is the rest of the line; sequences are "HEX|preview")
void cmdList(std::istringstream& is) {
  size_t start = 0, count = 0;
  is >> start >> count;
  if (!requireAttached()) return;
  count = std::min<size_t>(count, 500);
  uint8_t raw[kMaxPattern];
  size_t end = std::min(gHits.size(), start + count);
  for (size_t i = start; i < end; ++i) {
    const Hit& h = gHits[i];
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
    reply(line);
  }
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

void cmdUnfreeze(std::istringstream& is) {
  std::string as;
  is >> as;
  uint64_t addr = 0;
  if (!parseAddr(as, addr)) { reply("ERR usage: UNFREEZE <hexaddr>"); return; }
  std::lock_guard<std::mutex> lk(gMx);
  gFrozen.erase(addr);
  reply("OK");
}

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
    else if (cmd == "ATTACH") cmdAttach(is);
    else if (cmd == "SCAN") cmdScan(is);
    else if (cmd == "NEXT") cmdNext(is);
    else if (cmd == "LIST") cmdList(is);
    else if (cmd == "COUNT") reply("OK " + std::to_string(gHits.size()));
    else if (cmd == "RESET") { gHits.clear(); gPatterns.clear(); reply("OK"); }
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

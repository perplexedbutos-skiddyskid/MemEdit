// Root-side memory scanner for MemEdit. Line protocol on stdin/stdout (see README.md).
// Every command gets exactly one terminating line starting with "OK" or "ERR".
#include <algorithm>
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
constexpr size_t kMaxHits = 5'000'000;       // memory cap: 16 bytes per hit
constexpr uint64_t kMaxUserAddr = 1ull << 62; // keeps addresses valid as signed off_t

enum class VType { I32, I64, F32, F64 };

size_t typeSize(VType t) { return (t == VType::I32 || t == VType::F32) ? 4 : 8; }

bool parseType(const std::string& s, VType& t) {
  if (s == "i32") { t = VType::I32; return true; }
  if (s == "i64") { t = VType::I64; return true; }
  if (s == "f32") { t = VType::F32; return true; }
  if (s == "f64") { t = VType::F64; return true; }
  return false;
}

// Raw little-endian bits of a value, zero-extended to 64 bits.
bool parseValue(VType t, const std::string& s, uint64_t& bits) {
  if (s.empty()) return false;
  errno = 0;
  char* end = nullptr;
  switch (t) {
    case VType::I32: {
      long long v = strtoll(s.c_str(), &end, 10);
      if (errno || *end || v < INT32_MIN || v > INT32_MAX) return false;
      bits = static_cast<uint32_t>(static_cast<int32_t>(v));
      return true;
    }
    case VType::I64: {
      long long v = strtoll(s.c_str(), &end, 10);
      if (errno || *end) return false;
      bits = static_cast<uint64_t>(v);
      return true;
    }
    case VType::F32: {
      float f = strtof(s.c_str(), &end);
      if (errno || *end || !std::isfinite(f)) return false;
      uint32_t u;
      std::memcpy(&u, &f, sizeof u);
      bits = u;
      return true;
    }
    case VType::F64: {
      double d = strtod(s.c_str(), &end);
      if (errno || *end || !std::isfinite(d)) return false;
      std::memcpy(&bits, &d, sizeof bits);
      return true;
    }
  }
  return false;
}

std::string formatValue(VType t, uint64_t bits) {
  char buf[64];
  switch (t) {
    case VType::I32: snprintf(buf, sizeof buf, "%d", static_cast<int32_t>(static_cast<uint32_t>(bits))); break;
    case VType::I64: snprintf(buf, sizeof buf, "%lld", static_cast<long long>(bits)); break;
    case VType::F32: {
      uint32_t u = static_cast<uint32_t>(bits);
      float f;
      std::memcpy(&f, &u, sizeof f);
      snprintf(buf, sizeof buf, "%.7g", static_cast<double>(f));
      break;
    }
    case VType::F64: {
      double d;
      std::memcpy(&d, &bits, sizeof d);
      snprintf(buf, sizeof buf, "%.15g", d);
      break;
    }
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

// Returns -1, 0, 1 for a<b, a==b, a>b, or 2 when not comparable (NaN/Inf).
int compareValues(VType t, uint64_t a, uint64_t b) {
  switch (t) {
    case VType::I32: {
      auto x = static_cast<int32_t>(static_cast<uint32_t>(a));
      auto y = static_cast<int32_t>(static_cast<uint32_t>(b));
      return x < y ? -1 : (x > y ? 1 : 0);
    }
    case VType::I64: {
      auto x = static_cast<int64_t>(a), y = static_cast<int64_t>(b);
      return x < y ? -1 : (x > y ? 1 : 0);
    }
    case VType::F32: {
      uint32_t ua = static_cast<uint32_t>(a), ub = static_cast<uint32_t>(b);
      float x, y;
      std::memcpy(&x, &ua, sizeof x);
      std::memcpy(&y, &ub, sizeof y);
      return compareFloating(x, y);
    }
    case VType::F64: {
      double x, y;
      std::memcpy(&x, &a, sizeof x);
      std::memcpy(&y, &b, sizeof y);
      return compareFloating(x, y);
    }
  }
  return 2;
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

struct Hit { uint64_t addr; uint64_t prev; };
struct Frozen { VType type; uint64_t bits; };

// gFd and gFrozen are shared with the freeze thread and guarded by gMx (only the main thread writes them).
std::mutex gMx;
int gFd = -1;
std::map<uint64_t, Frozen> gFrozen;
std::atomic<bool> gQuit{false};

int gPid = 0;
std::string gCmdline;
VType gType = VType::I32;
std::vector<Hit> gHits;
bool gTruncated = false;

bool readBytes(uint64_t addr, void* buf, size_t len) {
  if (addr >= kMaxUserAddr) return false;
  return pread(gFd, buf, len, static_cast<off_t>(addr)) == static_cast<ssize_t>(len);
}

bool writeBytes(uint64_t addr, const void* buf, size_t len) {
  if (addr >= kMaxUserAddr) return false;
  return pwrite(gFd, buf, len, static_cast<off_t>(addr)) == static_cast<ssize_t>(len);
}

void freezeLoop() {
  while (!gQuit) {
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    std::lock_guard<std::mutex> lk(gMx);
    if (gFd < 0) continue;
    for (const auto& [addr, f] : gFrozen) writeBytes(addr, &f.bits, typeSize(f.type));
  }
}

void detach() {
  std::lock_guard<std::mutex> lk(gMx);
  if (gFd >= 0) close(gFd);
  gFd = -1;
  gFrozen.clear();
  gHits.clear();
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

void cmdScan(std::istringstream& is) {
  std::string ts, vs;
  is >> ts >> vs;
  VType t;
  uint64_t target = 0;
  if (!parseType(ts, t) || !parseValue(t, vs, target)) { reply("ERR usage: SCAN <i32|i64|f32|f64> <value>"); return; }
  if (!requireAttached()) return;
  bool ok = false;
  std::vector<Region> regions = readMaps(gPid, ok);
  if (!ok) { reply("ERR cannot read maps"); return; }

  gHits.clear();
  gTruncated = false;
  gType = t;
  const size_t sz = typeSize(t);
  const size_t step = std::min<size_t>(sz, 4);
  std::vector<uint8_t> buf(kChunk + 8);

  for (const Region& r : regions) {
    if (!scannable(r)) continue;
    for (uint64_t pos = r.start; pos < r.end && !gTruncated; pos += kChunk) {
      size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + sz - 1, r.end - pos));
      ssize_t got = pread(gFd, buf.data(), want, static_cast<off_t>(pos));
      if (got < static_cast<ssize_t>(sz)) continue;
      for (size_t i = 0; i < kChunk && i + sz <= static_cast<size_t>(got); i += step) {
        uint64_t v = 0;
        std::memcpy(&v, buf.data() + i, sz);
        if (compareValues(t, v, target) == 0) {
          if (gHits.size() >= kMaxHits) { gTruncated = true; break; }
          gHits.push_back({pos + i, v});
        }
      }
    }
  }
  reply("OK " + std::to_string(gHits.size()) + (gTruncated ? " truncated" : ""));
}

void cmdNext(std::istringstream& is) {
  std::string mode, vs;
  is >> mode >> vs;
  if (!requireAttached()) return;
  uint64_t target = 0;
  if (mode == "eq") {
    if (!parseValue(gType, vs, target)) { reply("ERR usage: NEXT eq <value>"); return; }
  } else if (mode != "changed" && mode != "unchanged" && mode != "inc" && mode != "dec") {
    reply("ERR unknown mode (eq|changed|unchanged|inc|dec)");
    return;
  }
  const size_t sz = typeSize(gType);
  std::vector<Hit> kept;
  kept.reserve(gHits.size() / 4 + 16);
  for (const Hit& h : gHits) {
    uint64_t cur = 0;
    if (!readBytes(h.addr, &cur, sz)) continue;  // unreadable now: drop
    bool match = false;
    if (mode == "eq") {
      match = compareValues(gType, cur, target) == 0;
    } else {
      int c = compareValues(gType, cur, h.prev);
      if (c == 2) continue;
      if (mode == "changed") match = c != 0;
      else if (mode == "unchanged") match = c == 0;
      else if (mode == "inc") match = c == 1;
      else match = c == -1;
    }
    if (match) kept.push_back({h.addr, cur});
  }
  gHits.swap(kept);
  reply("OK " + std::to_string(gHits.size()));
}

void cmdList(std::istringstream& is) {
  size_t start = 0, count = 0;
  is >> start >> count;
  if (!requireAttached()) return;
  count = std::min<size_t>(count, 500);
  const size_t sz = typeSize(gType);
  size_t end = std::min(gHits.size(), start + count);
  for (size_t i = start; i < end; ++i) {
    uint64_t cur = 0;
    bool ok = readBytes(gHits[i].addr, &cur, sz);
    bool fz;
    {
      std::lock_guard<std::mutex> lk(gMx);
      fz = gFrozen.count(gHits[i].addr) != 0;
    }
    char b[160];
    snprintf(b, sizeof b, "H %llx %s %c", static_cast<unsigned long long>(gHits[i].addr),
             ok ? formatValue(gType, cur).c_str() : "?", fz ? 'F' : 'U');
    fputs(b, stdout);
    fputc('\n', stdout);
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

void cmdWriteOrFreeze(std::istringstream& is, bool freeze) {
  std::string as, ts, vs;
  is >> as >> ts >> vs;
  uint64_t addr = 0, bits = 0;
  VType t;
  if (!parseAddr(as, addr) || !parseType(ts, t) || !parseValue(t, vs, bits)) {
    reply(freeze ? "ERR usage: FREEZE <hexaddr> <type> <value>" : "ERR usage: WRITE <hexaddr> <type> <value>");
    return;
  }
  if (!requireAttached()) return;
  const size_t sz = typeSize(t);
  if (!rangeWritable(addr, sz)) { reply("ERR address not in a writable mapping"); return; }
  if (!writeBytes(addr, &bits, sz)) { reply(std::string("ERR write failed: ") + strerror(errno)); return; }
  if (freeze) {
    std::lock_guard<std::mutex> lk(gMx);
    gFrozen[addr] = {t, bits};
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
    else if (cmd == "RESET") { gHits.clear(); reply("OK"); }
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

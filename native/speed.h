// SPEED, JUMP and TIMERS: speed hack and time jump for arm64 games. Included by scanner.cpp inside its anonymous namespace.
// The clock_gettime and gettimeofday GOT slots of the game's own libraries are pointed at speed_stub.S.

#if defined(__aarch64__)

extern "C" const uint8_t speed_stub_begin[], speed_stub_clock[], speed_stub_gtod[], speed_stub_end[];

constexpr uint64_t kSpeedData = 16384;           // matches SPEED_DATA; a multiple of 4K and 16K pages
constexpr uint64_t kSpeedMap = 2 * kSpeedData;   // code page(s), then data page(s)
constexpr uint64_t kSpeedMagic = 0x444545505354454dULL;

struct SpeedClock { int64_t realBase, fakeBase, milli; uint64_t calls; };
struct SpeedData { uint64_t orig[2]; uint32_t seq, pad; SpeedClock clk[9]; };

struct SpeedTimer { const char* name; int idx; };
const SpeedTimer kTimers[] = {{"mono", 1}, {"raw", 4}, {"coarse", 6}, {"boot", 7}, {"real", 0}, {"gtod", 8}};
constexpr uint32_t kDefaultTimers = 1u << 1 | 1u << 4 | 1u << 6 | 1u << 7;

struct A64Regs { uint64_t x[31], sp, pc, pstate; };

bool ptraceRegs(int op, int pid, A64Regs& r) {
  iovec io{&r, sizeof r};
  return ptrace(op, pid, reinterpret_cast<void*>(1 /* NT_PRSTATUS */), &io) == 0;
}

// Runs one syscall in the stopped thread using the "svc #0; brk #0" pair at 'at'.
bool remoteSyscall(int pid, const A64Regs& saved, uint64_t at, uint64_t nr, std::array<uint64_t, 6> a, uint64_t& ret) {
  A64Regs r = saved;
  for (int i = 0; i < 6; ++i) r.x[i] = a[i];
  r.x[8] = nr;
  r.pc = at;
  if (!ptraceRegs(PTRACE_SETREGSET, pid, r)) return false;
  long sig = 0;
  for (int tries = 0; tries < 16; ++tries) {
    int st = 0;
    if (ptrace(PTRACE_CONT, pid, nullptr, reinterpret_cast<void*>(sig)) != 0) return false;
    if (waitpid(pid, &st, __WALL) != pid || !WIFSTOPPED(st)) return false;
    if (WSTOPSIG(st) == SIGTRAP) {
      if (!ptraceRegs(PTRACE_GETREGSET, pid, r)) return false;
      ret = r.x[0];
      return ret < static_cast<uint64_t>(-4095);
    }
    sig = WSTOPSIG(st) == SIGSTOP ? 0 : WSTOPSIG(st);
  }
  return false;
}

int64_t clockNs(int id) {
  timespec t{};
  clock_gettime(id, &t);
  return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// Maps the stub and its data into the game. Returns the mapping address, or 0.
uint64_t installStub(const std::vector<Region>& regions, const uint64_t (&orig)[2]) {
  // 8 unused (zero) bytes at the end of an executable library mapping, for the syscall pair.
  uint64_t cave = 0;
  for (const Region& r : regions) {
    uint8_t b[8];
    if (r.x && r.path.find("/libc.so") != std::string::npos && readBytes(r.end - 8, b, 8) &&
        std::all_of(b, b + 8, [](uint8_t v) { return v == 0; })) { cave = r.end - 8; break; }
  }
  if (!cave) return 0;
  if (ptrace(PTRACE_ATTACH, gPid, nullptr, nullptr) != 0) return 0;
  uint64_t base = 0;
  int st = 0;
  A64Regs saved{};
  const uint32_t code[2] = {0xd4000001u /* svc #0 */, 0xd4200000u /* brk #0 */};
  const uint32_t zero[2] = {0, 0};
  if (waitpid(gPid, &st, __WALL) == gPid && WIFSTOPPED(st) && ptraceRegs(PTRACE_GETREGSET, gPid, saved) &&
      writeBytes(cave, code, sizeof code)) {
    uint64_t addr = 0, ignored = 0;
    // mmap(NULL, size, RW, PRIVATE|ANONYMOUS, -1, 0)
    if (remoteSyscall(gPid, saved, cave, 222, {0, kSpeedMap, 3, 0x22, static_cast<uint64_t>(-1), 0}, addr)) {
      SpeedData d{};
      d.orig[0] = orig[0];
      d.orig[1] = orig[1];
      for (const SpeedTimer& t : kTimers) {
        SpeedClock& c = d.clk[t.idx];
        c.realBase = c.fakeBase = clockNs(t.idx == 8 ? 0 : t.idx);
        c.milli = 1000;
      }
      const size_t n = static_cast<size_t>(speed_stub_end - speed_stub_begin);
      // mprotect(addr, codeSize, R|X)
      if (writeBytes(addr, speed_stub_begin, n) && writeBytes(addr + kSpeedData, &d, sizeof d) &&
          remoteSyscall(gPid, saved, cave, 226, {addr, kSpeedData, 5, 0, 0, 0}, ignored))
        base = addr;
    }
    writeBytes(cave, zero, sizeof zero);
    ptraceRegs(PTRACE_SETREGSET, gPid, saved);
  }
  ptrace(PTRACE_DETACH, gPid, nullptr, nullptr);
  return base;
}

// Collects the addresses of the clock_gettime GOT slots of one loaded arm64 library.
void findClockSlots(uint64_t start, std::vector<uint64_t> (&slots)[2]) {
  Elf64_Ehdr eh{};
  if (!readBytes(start, &eh, sizeof eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != 183 /* AArch64 */ || eh.e_type != ET_DYN ||
      eh.e_phnum == 0 || eh.e_phnum > 128)
    return;
  std::vector<Elf64_Phdr> ph(eh.e_phnum);
  if (!readBytes(start + eh.e_phoff, ph.data(), ph.size() * sizeof(Elf64_Phdr))) return;
  uint64_t bias = 0, dyn = 0, dynSize = 0;
  bool haveLoad = false;
  for (const auto& p : ph) {
    if (p.p_type == PT_LOAD && !haveLoad) { bias = start - (p.p_vaddr & ~0xfffULL); haveLoad = true; }
    if (p.p_type == PT_DYNAMIC) { dyn = p.p_vaddr; dynSize = p.p_memsz; }
  }
  if (!haveLoad || !dyn) return;
  uint64_t strtab = 0, symtab = 0, jmprel = 0, jmpsz = 0, rela = 0, relasz = 0;
  for (uint64_t off = 0; off + sizeof(Elf64_Dyn) <= dynSize; off += sizeof(Elf64_Dyn)) {
    Elf64_Dyn d{};
    if (!readBytes(bias + dyn + off, &d, sizeof d) || d.d_tag == DT_NULL) break;
    const uint64_t v = d.d_un.d_val;
    switch (d.d_tag) {
      case DT_STRTAB: strtab = v; break;
      case DT_SYMTAB: symtab = v; break;
      case DT_JMPREL: jmprel = v; break;
      case DT_PLTRELSZ: jmpsz = v; break;
      case DT_RELA: rela = v; break;
      case DT_RELASZ: relasz = v; break;
    }
  }
  if (!strtab || !symtab) return;
  const std::pair<uint64_t, uint64_t> tables[] = {{jmprel, jmpsz}, {rela, relasz}};
  for (auto [table, size] : tables) {
    if (!table || size > (64u << 20)) continue;
    std::vector<Elf64_Rela> rs(size / sizeof(Elf64_Rela));
    if (rs.empty() || !readBytes(bias + table, rs.data(), rs.size() * sizeof(Elf64_Rela))) continue;
    for (const auto& r : rs) {
      const uint32_t type = ELF64_R_TYPE(r.r_info), idx = ELF64_R_SYM(r.r_info);
      if (!idx || (type != 1026 /* JUMP_SLOT */ && type != 1025 /* GLOB_DAT */)) continue;
      Elf64_Sym s{};
      char name[14] = {};
      if (readBytes(bias + symtab + idx * sizeof s, &s, sizeof s) &&
          readBytes(bias + strtab + s.st_name, name, 13)) {
        // "clock_gettime" and "gettimeofday" are 13 and 12 characters
        char end = 1;
        if (memcmp(name, "gettimeofday", 13) == 0) slots[1].push_back(bias + r.r_offset);
        else if (memcmp(name, "clock_gettime", 13) == 0 && readBytes(bias + strtab + s.st_name + 13, &end, 1) && !end)
          slots[0].push_back(bias + r.r_offset);
      }
    }
  }
}

// Hooks every game library (including newly loaded ones) and returns the stub's address, or 0 after replying ERR.
uint64_t hookGame(size_t& hooked) {
  bool ok = false;
  const std::vector<Region> regions = readMaps(gPid, ok);
  if (!ok) { reply("ERR cannot read maps"); return 0; }
  std::vector<uint64_t> slots[2];
  for (const Region& r : regions)
    if (r.r && (startsWith(r.path, "/data/app/") || startsWith(r.path, "/data/data/") || startsWith(r.path, "/data/user/")))
      findClockSlots(r.start, slots);
  if (slots[0].empty() && slots[1].empty()) {
    reply("ERR no arm64 game library using these timers (32-bit game, or not loaded yet)");
    return 0;
  }
  auto inLibc = [&](uint64_t a) {
    for (const Region& r : regions)
      if (a >= r.start && a < r.end) return r.x && r.path.find("/libc.so") != std::string::npos;
    return false;
  };
  const uint64_t offs[2] = {static_cast<uint64_t>(speed_stub_clock - speed_stub_begin),
                            static_cast<uint64_t>(speed_stub_gtod - speed_stub_begin)};
  uint64_t stub = 0, orig[2] = {0, 0};
  std::vector<uint64_t> fresh[2];  // slots still pointing at libc
  hooked = 0;
  for (int i = 0; i < 2; ++i)
    for (uint64_t slot : slots[i]) {
      uint64_t v = 0, magic = 0;
      if (!readBytes(slot, &v, 8)) continue;
      if (inLibc(v)) { orig[i] = v; fresh[i].push_back(slot); }
      else if (readBytes(v - 8, &magic, 8) && magic == kSpeedMagic) { stub = v - offs[i]; ++hooked; }
    }
  if (!stub) {
    if (!orig[0] && !orig[1]) { reply("ERR timers are already redirected by something else"); return 0; }
    stub = installStub(regions, orig);
    if (!stub) { reply("ERR could not inject (game already traced, or blocked by the device)"); return 0; }
  }
  for (int i = 0; i < 2; ++i) {
    if (fresh[i].empty() || !writeBytes(stub + kSpeedData + 8 * i, &orig[i], 8)) continue;
    const uint64_t entry = stub + offs[i];
    for (uint64_t slot : fresh[i])
      if (writeBytes(slot, &entry, 8)) ++hooked;
  }
  if (!hooked) { reply("ERR could not patch any library"); return 0; }
  return stub;
}

// Optional trailing list such as "mono,boot,gtod".
bool parseTimers(std::istringstream& is, uint32_t& mask) {
  std::string s, tok;
  if (!(is >> s)) { mask = kDefaultTimers; return true; }
  mask = 0;
  std::istringstream list(s);
  while (std::getline(list, tok, ',')) {
    bool found = false;
    for (const SpeedTimer& t : kTimers)
      if (tok == t.name) { mask |= 1u << t.idx; found = true; }
    if (!found) return false;
  }
  return mask != 0;
}

// Rebases the timers so they stay continuous, then applies 'change' to each.
template <class Fn>
bool updateTimers(uint64_t stub, Fn change) {
  SpeedData d{};
  const uint64_t at = stub + kSpeedData;
  if (!readBytes(at, &d, sizeof d)) return false;
  const uint32_t odd = d.seq | 1, even = odd + 1;
  if (!writeBytes(at + offsetof(SpeedData, seq), &odd, 4)) return false;
  bool ok = true;
  for (const SpeedTimer& t : kTimers) {
    SpeedClock& c = d.clk[t.idx];
    const int64_t now = clockNs(t.idx == 8 ? 0 : t.idx);
    c.fakeBase += (now - c.realBase) * c.milli / 1000;
    c.realBase = now;
    change(t.idx, c);
    // the call counter is left to the game
    ok &= writeBytes(at + offsetof(SpeedData, clk) + t.idx * sizeof c, &c, offsetof(SpeedClock, calls));
  }
  return writeBytes(at + offsetof(SpeedData, seq), &even, 4) && ok;
}

// SPEED <factor> [timers]: listed timers run at the factor, the others at 1x.
// JUMP <seconds> [timers]: listed timers skip forward once; their speed is unchanged.
void cmdSpeedOrJump(std::istringstream& is, bool jump) {
  double v = 0;
  uint32_t mask = 0;
  const bool good = (is >> v) && (jump ? v > 0 && v <= 1e7 : v >= 0.1 && v <= 16) && parseTimers(is, mask);
  if (!good) { reply(jump ? "ERR usage: JUMP <seconds> [timers]" : "ERR usage: SPEED <0.1-16> [timers]"); return; }
  if (!requireAttached()) return;
  size_t hooked = 0;
  const uint64_t stub = hookGame(hooked);
  if (!stub) return;
  const bool done = updateTimers(stub, [&](int idx, SpeedClock& c) {
    const bool sel = mask & (1u << idx);
    if (jump) { if (sel) c.fakeBase += std::llround(v * 1e9); }
    else c.milli = sel ? std::lround(v * 1000) : 1000;
  });
  if (!done) { reply("ERR cannot write timer data"); return; }
  char b[64];
  snprintf(b, sizeof b, jump ? "OK jumped %g s (%zu hooks)" : "OK speed %gx (%zu hooks)", v, hooked);
  reply(b);
}

// TIMERS: hooks the game if needed and reports "T <name> <calls in the last 500 ms>".
void cmdTimers() {
  if (!requireAttached()) return;
  size_t hooked = 0;
  const uint64_t stub = hookGame(hooked);
  if (!stub) return;
  SpeedData a{}, b{};
  if (!readBytes(stub + kSpeedData, &a, sizeof a)) { reply("ERR cannot read timer data"); return; }
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  if (!readBytes(stub + kSpeedData, &b, sizeof b)) { reply("ERR cannot read timer data"); return; }
  for (const SpeedTimer& t : kTimers)
    reply(std::string("T ") + t.name + " " + std::to_string(b.clk[t.idx].calls - a.clk[t.idx].calls));
  reply("OK");
}

#else

void cmdSpeedOrJump(std::istringstream&, bool) { reply("ERR speed hack needs an arm64 device"); }
void cmdTimers() { reply("ERR speed hack needs an arm64 device"); }

#endif

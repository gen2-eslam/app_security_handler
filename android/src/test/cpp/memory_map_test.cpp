// Tests memory_map.h on a computer, with made-up memory lists:
//
//   clang++ -std=c++17 -fsanitize=address,undefined -fno-sanitize-recover=all \
//     android/src/test/cpp/memory_map_test.cpp -o memory_map_test && ./memory_map_test

#include "../../main/cpp/memory_map.h"

#include <stdlib.h>

#include <random>

namespace {

int checks = 0;

void Check(bool is_right, const char* what, int line) {
  checks++;
  if (is_right) return;
  fprintf(stderr, "line %d: %s\n", line, what);
  exit(1);
}
#define CHECK(condition) Check(condition, #condition, __LINE__)

using Names = std::vector<std::string>;

constexpr const char* kClean =
    "1000-2000 r--p 00000000 fe:00 1 /system/lib64/libc.so\n"
    "2000-4000 r-xp 00001000 fe:00 1 /system/lib64/libc.so\n"
    "4000-5000 r--p 00003000 fe:00 1 /system/lib64/libc.so\n"
    "5000-6000 rw-p 00004000 fe:00 1 /system/lib64/libc.so\n"
    "6000-7000 rw-p 00000000 00:00 0 [anon:.bss]\n"
    "10000-12000 r-xp 00004000 fe:01 2 /data/app/~~a==/b==/base.apk\n"
    "12000-13000 r--p 00006000 fe:01 2 /data/app/~~a==/b==/base.apk\n"
    "13000-14000 rw-p 00007000 fe:01 2 /data/app/~~a==/b==/base.apk\n"
    "20000-21000 r-xp 00000000 fe:02 3 /data/dalvik-cache/arm64/base.odex\n"
    "30000-31000 r-xs 00000000 00:01 4 /memfd:jit-cache (deleted)\n"
    "40000-41000 r-xp 00000000 00:00 0 [vdso]\n";

const std::vector<Range> kLoaded = {{0x1000, 0x7000}, {0x10000, 0x14000}};

std::vector<Mapping> With(const std::string& line) { return ParseMappings(kClean + line); }

void TestParser() {
  const auto clean = ParseMappings(kClean);
  CHECK(clean.size() == 11);
  CHECK(clean[1].start == 0x2000 && clean[1].end == 0x4000 && clean[1].offset == 0x1000);
  CHECK(clean[1].is_executable && !clean[1].is_writable && clean[3].is_writable);
  CHECK(clean[4].path == "[anon:.bss]" && !clean[4].HasFile());
  CHECK(ParseMappings("").empty());
  CHECK(ParseMappings("\n\nno list\n1000-\n1000-2000\n1000-2000 r-xp\n").empty());
  // The end is not after the start.
  CHECK(ParseMappings("2000-1000 r-xp 0 0:0 0 /a\n1000-1000 r-xp 0 0:0 0 /a\n").empty());
  const auto no_path = ParseMappings("1000-2000 rwxp 00000000 00:00 0");
  CHECK(no_path.size() == 1 && no_path[0].path.empty() && IsForeignCode(no_path[0]));
  CHECK(ParseMappings("1000-2000 r-xp 0 0:0 0 /a b/c d.so")[0].path == "/a b/c d.so");
  CHECK(!ParseMappings("ffffffffffffffffffff-1 r-xp 0 0:0 0 /a\n").size());
}

void TestCleanMemory() {
  const auto clean = ParseMappings(kClean);
  CHECK(FindWritableCode(clean).empty());
  CHECK(FindHiddenLibraries(clean, kLoaded).empty());
  CHECK(!IsWritableAgain({0x4000, 0x5000}, clean));
  CHECK(std::none_of(clean.begin(), clean.end(), IsForeignCode));
}

void TestWritableCode() {
  CHECK(FindWritableCode(With("50000-51000 rwxp 0 fe:0 9 /system/lib64/libart.so\n")) ==
        Names{"libart.so"});
  // Removing the file afterwards does not hide it.
  CHECK(FindWritableCode(With("50000-51000 rwxp 0 fe:0 9 /data/app/x/libx.so (deleted)\n")) ==
        Names{"libx.so (deleted)"});
  // Memory of compilers, which has no file.
  CHECK(FindWritableCode(With("50000-51000 rwxp 0 0:0 0\n")).empty());
  CHECK(FindWritableCode(With("50000-51000 rwxs 0 0:1 4 /memfd:jit-cache (deleted)\n")).empty());
}

void TestHiddenLibraries() {
  const auto hidden = [](const char* line) { return FindHiddenLibraries(With(line), kLoaded); };
  CHECK(hidden("50000-51000 r-xp 0 fe:0 9 /data/app/x/libevil.so\n") == Names{"libevil.so"});
  CHECK(hidden("50000-51000 r-xp 0 fe:0 9 /data/app/x/base.apk\n") == Names{"base.apk"});
  CHECK(hidden("50000-51000 r--p 0 fe:0 9 /data/app/x/libdata.so\n").empty());
  CHECK(hidden("50000-51000 r-xp 0 fe:0 9 /system/framework/arm64/boot.oat\n").empty());
  CHECK(hidden("50000-51000 r-xp 0 fe:0 9 /system/bin/linker64\n").empty());
  // No list at all is not the same as a library that hides.
  CHECK(FindHiddenLibraries(ParseMappings(kClean), {}).size() == 2);
}

void TestTables() {
  const auto mappings = With("50000-51000 rw-p 0 fe:0 9 /data/app/x/liba.so\n");
  CHECK(IsWritableAgain({0x50000, 0x51000}, mappings));
  CHECK(IsWritableAgain({0x4f000, 0x50001}, mappings));
  CHECK(!IsWritableAgain({0x4f000, 0x50000}, mappings));
  CHECK(!IsWritableAgain({0x51000, 0x52000}, mappings));
}

void TestTargets() {
  const Range own = {0x10000, 0x14000};
  const auto mappings = With(
      "50000-51000 r-xp 0 fe:0 9 /data/app/x/libother.so\n"
      "51000-52000 r--p 0 fe:0 9 /data/app/x/libother.so\n"
      "60000-61000 r-xp 0 0:0 0\n"
      "70000-71000 r-xp 0 0:0 9 /systemless/libevil.so\n");
  CHECK(!IsUnexpectedCode(0x10010, own, mappings));
  CHECK(!IsUnexpectedCode(0x2010, own, mappings));
  CHECK(!IsUnexpectedCode(0x40010, own, mappings));
  CHECK(IsUnexpectedCode(0x50010, own, mappings));
  CHECK(!IsUnexpectedCode(0x51010, own, mappings));
  CHECK(IsUnexpectedCode(0x60010, own, mappings));
  CHECK(IsUnexpectedCode(0x70010, own, mappings));
  for (const uint64_t nowhere : {0ull, 0x999999ull, ~0ull}) {
    CHECK(!IsUnexpectedCode(nowhere, own, mappings));
  }
}

// Broken lists must not crash, read out of bounds or overflow.
void TestBrokenLists() {
  std::mt19937 random(1);
  const std::string letters = "0123456789abcdef- rwxps:/\n[](.so\0", clean = kClean;
  for (int round = 0; round < 20000; round++) {
    std::string text = clean.substr(random() % clean.size());
    for (size_t change = random() % 20; change > 0 && !text.empty(); change--) {
      const size_t at = random() % text.size();
      switch (random() % 3) {
        case 0: text[at] = letters[random() % letters.size()]; break;
        case 1: text.erase(at, random() % 9); break;
        default: text.insert(at, 1, static_cast<char>(random() % 256));
      }
    }
    auto mappings = ParseMappings(text);
    for (const auto& mapping : mappings) {
      CHECK(mapping.start < mapping.end);
      IsForeignCode(mapping);
      IsRemovedLibrary(mapping);
      IsUnexpectedCode(mapping.start, {0, 1}, mappings);
    }
    for (size_t i = 0; i < mappings.size(); i++) IsReplacedAfter(mappings, i);
    FindWritableCode(mappings);
    FindHiddenLibraries(mappings, kLoaded);
    IsWritableAgain({random(), random()}, mappings);
  }
}

}  // namespace

int main() {
  TestParser();
  TestCleanMemory();
  TestWritableCode();
  TestHiddenLibraries();
  TestTables();
  TestTargets();
  TestBrokenLists();
  printf("%d checks passed\n", checks);
}

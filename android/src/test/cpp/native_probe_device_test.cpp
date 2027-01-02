// Runs the real checks of native_probe.cpp in a process of its own on a device or an
// emulator, and changes only the memory of that process. It is not part of the
// package. Build it with the NDK and run it with adb, see doc/device_testing.md.

#include "../../main/cpp/native_probe.cpp"

#include <dlfcn.h>
#include <stdlib.h>
#include <sys/mman.h>

// The table of this program has it, because its address is taken below.
extern "C" int atoi(const char*);
int (*const volatile kImported)(const char*) = atoi;

namespace {

void Expect(const char* what, const std::vector<std::string>& expected) {
  std::vector<std::string> changes;
  const bool is_read = FindMemoryChanges(&changes);
  printf("%-28s", what);
  for (const auto& change : changes) printf(" %s", change.c_str());
  const bool is_right = is_read && changes == expected;
  printf("%s\n", is_right ? "  ok" : "  FAILED");
  if (!is_right) exit(1);
}

// A file with a page of code, loaded without the linker.
void* MapCode(const char* path, int access) {
  const int file = open(path, O_RDONLY);
  void* code = mmap(nullptr, 4 * sysconf(_SC_PAGESIZE), access, MAP_PRIVATE, file, 0);
  close(file);
  if (code == MAP_FAILED) perror(path);
  return code;
}

}  // namespace

// The argument is a library that this program does not load itself.
int main(int count, char** arguments) {
  if (count != 2) return 2;
  const size_t page = sysconf(_SC_PAGESIZE);
  const std::string library = FileName(arguments[1]);
  const std::string program = FileName(arguments[0]);
  Expect("clean", {});

  void* code = MapCode(arguments[1], PROT_READ | PROT_EXEC);
  if (code == MAP_FAILED) return 1;
  Expect("library without the linker", {"hidden:" + library});
  munmap(code, 4 * page);
  Expect("removed again", {});

  void* loaded = dlopen(arguments[1], RTLD_NOW);
  if (loaded == nullptr) {
    printf("dlopen: %s\n", dlerror());
    return 1;
  }
  Expect("library from the linker", {});

  Loaded own;
  dl_iterate_phdr(AddLoaded, &own);
  if (own.own_tables.empty()) return 1;
  const Table table = own.own_tables[0];
  auto* start = reinterpret_cast<void*>(table.start / page * page);
  const size_t size = (table.start + table.size) / page * page - table.start / page * page;
  mprotect(start, size, PROT_READ | PROT_WRITE);
  Expect("table can be written", {"writableTable:" + program});

  // Lead one import to a function of the other library.
  auto* value = reinterpret_cast<uintptr_t*>(table.start);
  auto* const end = value + table.size / sizeof(uintptr_t);
  value = std::find(value, end, reinterpret_cast<uintptr_t>(&atoi));
  void* other = dlsym(loaded, "JNI_OnLoad");
  if (value == end || other == nullptr) {
    printf("no import to change\n");
    return 1;
  }
  const uintptr_t original = *value;
  *value = reinterpret_cast<uintptr_t>(other);
  mprotect(start, size, PROT_READ);
  Expect("import leads elsewhere", {"import:app_security_handler"});
  mprotect(start, size, PROT_READ | PROT_WRITE);
  *value = original;
  mprotect(start, size, PROT_READ);
  Expect("restored", {});

  auto* const function = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(other) / page * page);
  if (mprotect(function, page, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
    // Newer systems forbid this for a file.
    printf("%-28s not possible here: %s\n", "code can be written", strerror(errno));
  } else {
    Expect("code can be written", {"writableCode:" + library});
    mprotect(function, page, PROT_READ | PROT_EXEC);
  }
  Expect("clean at the end", {});
  printf("passed\n");
}

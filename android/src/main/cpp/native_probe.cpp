// Reads the system with direct system calls, and finds code that was changed in
// memory.
//
// Hooking tools often replace the functions of Java and libc that read files, to
// hide themselves. A direct system call does not go through those functions.

#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <iterator>
#include <string>
#include <vector>

#include "memory_map.h"

namespace {

// Returns the result, or a negative error number.
inline long Call(long number, long a = 0, long b = 0, long c = 0, long d = 0,
                 long e = 0, long f = 0) {
#if defined(__aarch64__)
  register long x8 asm("x8") = number;
  register long x0 asm("x0") = a;
  register long x1 asm("x1") = b;
  register long x2 asm("x2") = c;
  register long x3 asm("x3") = d;
  register long x4 asm("x4") = e;
  register long x5 asm("x5") = f;
  asm volatile("svc #0"
               : "+r"(x0)
               : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
               : "memory", "cc");
  return x0;
#elif defined(__x86_64__)
  long result;
  register long r10 asm("r10") = d;
  register long r8 asm("r8") = e;
  register long r9 asm("r9") = f;
  asm volatile("syscall"
               : "=a"(result)
               : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
               : "rcx", "r11", "memory", "cc");
  return result;
#else
  // On 32-bit devices this goes through libc.
  const long result = syscall(number, a, b, c, d, e, f);
  return result == -1 ? -errno : result;
#endif
}

inline long Address(const void* pointer) {
  return static_cast<long>(reinterpret_cast<uintptr_t>(pointer));
}

class File {
 public:
  explicit File(const char* path, int flags = 0)
      : descriptor_(Call(__NR_openat, AT_FDCWD, Address(path),
                         O_RDONLY | O_CLOEXEC | flags)) {}
  ~File() {
    if (IsOpen()) Call(__NR_close, descriptor_);
  }
  File(const File&) = delete;
  File& operator=(const File&) = delete;

  bool IsOpen() const { return descriptor_ >= 0; }
  long descriptor() const { return descriptor_; }

  long Read(void* buffer, size_t size) const {
    return Call(__NR_read, descriptor_, Address(buffer), size);
  }

  // Fills the whole buffer, or returns false.
  bool ReadAt(void* buffer, size_t size, uint64_t offset) const {
    auto* target = static_cast<uint8_t*>(buffer);
    while (size > 0) {
#if defined(__LP64__)
      const long count = Call(__NR_pread64, descriptor_, Address(target), size,
                              static_cast<long>(offset));
#else
      const long count = pread64(static_cast<int>(descriptor_), target, size,
                                 static_cast<off64_t>(offset));
#endif
      if (count <= 0) return false;
      target += count;
      offset += count;
      size -= count;
    }
    return true;
  }

  // Negative if it is not known.
  int64_t Size() const {
#if defined(__LP64__)
    return Call(__NR_lseek, descriptor_, 0, SEEK_END);
#else
    return lseek64(static_cast<int>(descriptor_), 0, SEEK_END);
#endif
  }

 private:
  const long descriptor_;
};

bool ReadAll(const char* path, std::string* content) {
  const File file(path);
  if (!file.IsOpen()) return false;
  char buffer[4096];
  while (true) {
    const long count = file.Read(buffer, sizeof(buffer));
    if (count == -EINTR) continue;
    if (count < 0) return false;
    if (count == 0) return true;
    content->append(buffer, count);
  }
}

bool ReadMappings(std::vector<Mapping>* mappings) {
  std::string maps;
  if (!ReadAll("/proc/self/maps", &maps)) return false;
  *mappings = ParseMappings(maps);
  return true;
}

// Unlike a pointer, this cannot crash if the memory is gone or not readable.
bool ReadMemory(uint64_t address, void* buffer, size_t size, const File& memory) {
  iovec local = {buffer, size};
  iovec remote = {reinterpret_cast<void*>(static_cast<uintptr_t>(address)), size};
  const long count = Call(__NR_process_vm_readv, Call(__NR_getpid),
                          Address(&local), 1, Address(&remote), 1, 0);
  if (count == static_cast<long>(size)) return true;
  // Android 10 makes system code executable but not readable.
  return memory.IsOpen() && memory.ReadAt(buffer, size, address);
}

// Whether the kernel gave this process its own copy of a page, which it does when
// something writes to it.
bool IsPrivateCopy(uint64_t page) {
  constexpr uint64_t kPresent = 1ull << 63;
  constexpr uint64_t kSwapped = 1ull << 62;
  constexpr uint64_t kFromFile = 1ull << 61;
  return (page & (kPresent | kSwapped)) != 0 && (page & kFromFile) == 0;
}

// Whether the code in memory differs from its file. `is_compared` becomes true if at
// least a part of the code could be checked.
bool IsModified(const Mapping& mapping, size_t page_size, const File& pagemap,
                const File& memory, bool* is_compared) {
  const File file(mapping.path.c_str());
  if (!file.IsOpen()) return false;
  const size_t count = (mapping.end - mapping.start) / page_size;
  std::vector<uint64_t> pages(count);
  const bool has_pages =
      pagemap.IsOpen() &&
      pagemap.ReadAt(pages.data(), count * sizeof(uint64_t),
                     mapping.start / page_size * sizeof(uint64_t));
  // Android hides the page map from release builds. Everything is compared then, which
  // is a lot of code, so many pages are read at once.
  constexpr size_t kPagesAtOnce = 16;
  const auto needs_compare = [&](size_t i) {
    return !has_pages || IsPrivateCopy(pages[i]);
  };
  std::vector<uint8_t> now(kPagesAtOnce * page_size);
  std::vector<uint8_t> original(kPagesAtOnce * page_size);
  // False if the pages could not be read.
  const auto compare = [&](size_t first, size_t size, bool* is_same) {
    const uint64_t distance = first * page_size;
    const size_t bytes = size * page_size;
    if (!ReadMemory(mapping.start + distance, now.data(), bytes, memory) ||
        !file.ReadAt(original.data(), bytes, mapping.offset + distance)) {
      return false;
    }
    *is_same = memcmp(now.data(), original.data(), bytes) == 0;
    return true;
  };
  for (size_t i = 0; i < count;) {
    if (!needs_compare(i)) {
      *is_compared = true;
      i++;
      continue;
    }
    size_t size = 1;
    while (size < kPagesAtOnce && i + size < count && needs_compare(i + size)) size++;
    bool is_same = true;
    if (compare(i, size, &is_same)) {
      *is_compared = true;
      if (!is_same) return true;
    } else {
      // One page that cannot be read must not hide the others.
      for (size_t page = i; page < i + size; page++) {
        if (!compare(page, 1, &is_same)) continue;
        *is_compared = true;
        if (!is_same) return true;
      }
    }
    i += size;
  }
  return false;
}

// What hooking tools change most. Every app runs these and can read their files.
constexpr const char* kImportantCode[] = {"libc.so", "libart.so", "linker64",
                                          "linker",  "libflutter.so", "libapp.so"};

// `unchecked` gets the important files whose code could not be compared, also those of
// `required` that are not there. Other files are left out: an honest device can have
// one that the app may not read.
bool FindModifiedCode(const std::vector<std::string>& required,
                      std::vector<std::string>* names,
                      std::vector<std::string>* unchecked) {
  std::vector<Mapping> mappings;
  if (!ReadMappings(&mappings)) return false;
  const size_t page_size = sysconf(_SC_PAGESIZE);
  const File pagemap("/proc/self/pagemap");
  const File memory("/proc/self/mem");
  // The file that this code is in: the library, or the APK that holds it.
  const auto here = reinterpret_cast<uintptr_t>(&ReadMappings);
  std::string own_path;
  for (const auto& mapping : mappings) {
    if (here >= mapping.start && here < mapping.end) own_path = mapping.path;
  }
  bool is_any_compared = false;
  std::vector<std::string> seen;
  for (size_t i = 0; i < mappings.size(); i++) {
    const Mapping& mapping = mappings[i];
    if (!mapping.is_executable || !mapping.HasFile()) continue;
    const std::string name = FileName(mapping.path);
    AddOnce(name, &seen);
    if (std::find(names->begin(), names->end(), name) != names->end()) continue;
    bool is_compared = false;
    if (IsReplacedAfter(mappings, i) ||
        IsModified(mapping, page_size, pagemap, memory, &is_compared)) {
      names->push_back(name);
      continue;
    }
    is_any_compared = is_any_compared || is_compared;
    const bool is_important =
        mapping.path == own_path ||
        std::find(std::begin(kImportantCode), std::end(kImportantCode), name) !=
            std::end(kImportantCode);
    if (!is_compared && is_important) AddOnce(name, unchecked);
  }
  for (const auto& name : required) {
    if (std::find(seen.begin(), seen.end(), name) == seen.end()) AddOnce(name, unchecked);
  }
  // Every app runs code from files, so without any of them something is wrong.
  return is_any_compared || !names->empty();
}

// Whether a library runs from memory that has no real file. Frida loads itself like
// that, and a changed version can use any name. Java's compiler also has such memory,
// but no library in it.
bool HasLibraryInMemory() {
  std::vector<Mapping> mappings;
  if (!ReadMappings(&mappings)) return false;
  const File memory("/proc/self/mem");
  const Mapping* first = nullptr;
  for (const auto& mapping : mappings) {
    if (mapping.path.rfind("/memfd:", 0) != 0) continue;
    if (mapping.offset == 0) first = &mapping;
    if (!mapping.is_executable || first == nullptr || first->path != mapping.path) continue;
    char start[SELFMAG];
    if (ReadMemory(first->start, start, sizeof(start), memory) &&
        memcmp(start, ELFMAG, SELFMAG) == 0) {
      return true;
    }
  }
  return false;
}

// Where a library is loaded, in whole pages. Empty if it has no memory.
Range RangeOf(const dl_phdr_info& info) {
  uint64_t start = UINT64_MAX;
  uint64_t end = 0;
  for (int i = 0; i < info.dlpi_phnum; i++) {
    const auto& part = info.dlpi_phdr[i];
    if (part.p_type != PT_LOAD) continue;
    start = std::min<uint64_t>(start, info.dlpi_addr + part.p_vaddr);
    end = std::max<uint64_t>(end, info.dlpi_addr + part.p_vaddr + part.p_memsz);
  }
  if (start >= end) return {0, 0};
  const uint64_t page_size = sysconf(_SC_PAGESIZE);
  return {start / page_size * page_size, (end + page_size - 1) / page_size * page_size};
}

bool IsFromApp(const dl_phdr_info& info) {
  const std::string path = info.dlpi_name == nullptr ? "" : info.dlpi_name;
  const auto starts_with = [&](const char* folder) { return path.rfind(folder, 0) == 0; };
  return starts_with("/data/app/") || starts_with("/data/data/") ||
         starts_with("/data/user/") || starts_with("/mnt/expand/");
}

int AddAppLibrary(dl_phdr_info* info, size_t, void* ranges) {
  const Range range = RangeOf(*info);
  if (IsFromApp(*info) && range.end > 0) {
    static_cast<std::vector<Range>*>(ranges)->push_back(range);
  }
  return 0;
}

// Android copies a library that was made for pages of 4 KB into memory if the device
// has larger pages. Its code then belongs to no file, but the linker still knows it.
std::vector<Mapping> FindForeignCode(const std::vector<Mapping>& mappings) {
  std::vector<Range> copies;
  if (sysconf(_SC_PAGESIZE) > 4096) dl_iterate_phdr(AddAppLibrary, &copies);
  std::vector<Mapping> foreign;
  for (const auto& mapping : mappings) {
    if (!IsForeignCode(mapping)) continue;
    const bool is_unnamed = mapping.path.empty() || mapping.path.rfind("[anon", 0) == 0;
    const bool is_copy =
        is_unnamed && std::any_of(copies.begin(), copies.end(), [&](const Range& range) {
          return mapping.start >= range.start && mapping.end <= range.end;
        });
    if (!is_copy) foreign.push_back(mapping);
  }
  return foreign;
}

struct Table {
  uint64_t start;
  size_t size;
  std::string library;
};

// Each library calls the functions of other libraries through a table, in the part
// of its data that is read-only after loading.
int AddTables(dl_phdr_info* info, size_t, void* tables) {
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const auto& part = info->dlpi_phdr[i];
    if (part.p_type != PT_GNU_RELRO || info->dlpi_name == nullptr) continue;
    static_cast<std::vector<Table>*>(tables)->push_back(
        {info->dlpi_addr + part.p_vaddr, part.p_memsz, FileName(info->dlpi_name)});
  }
  return 0;
}

// The libraries with a table that leads to foreign code.
bool FindChangedTables(std::vector<std::string>* names) {
  std::vector<Table> tables;
  dl_iterate_phdr(AddTables, &tables);
  std::vector<Mapping> mappings;
  if (!ReadMappings(&mappings)) return false;
  const std::vector<Mapping> foreign = FindForeignCode(mappings);
  if (foreign.empty()) return true;
  const File memory("/proc/self/mem");
  std::vector<uintptr_t> values;
  for (const auto& table : tables) {
    values.assign(table.size / sizeof(uintptr_t), 0);
    if (!ReadMemory(table.start, values.data(), values.size() * sizeof(uintptr_t),
                    memory)) {
      continue;
    }
    // Such libraries can call themselves and each other. A hook in any other library
    // that leads to one is still found.
    const Mapping* home = FindMapping(mappings, table.start);
    const bool is_removed = home != nullptr && IsRemovedLibrary(*home);
    if (std::any_of(values.begin(), values.end(), [&](uintptr_t value) {
          const Mapping* target = FindMapping(foreign, value);
          return target != nullptr && !(is_removed && IsRemovedLibrary(*target));
        })) {
      names->push_back(table.library);
    }
  }
  return true;
}

// The addresses of Android's own records of these Java methods. Empty if Android
// gives numbers instead, as it does in debug builds.
std::vector<uint64_t> MethodAddresses(JNIEnv* env, jobjectArray methods) {
  std::vector<uint64_t> addresses;
  for (jsize i = 0; i < env->GetArrayLength(methods); i++) {
    jobject method = env->GetObjectArrayElement(methods, i);
    const auto address =
        reinterpret_cast<uintptr_t>(env->FromReflectedMethod(method));
    env->DeleteLocalRef(method);
    if (address == 0 || address % sizeof(void*) != 0) return {};
    addresses.push_back(address);
  }
  return addresses;
}

// The size of a record, which depends on the Android version. The records of the
// methods of one class are next to each other. 0 if it is not clear.
size_t MethodSize(std::vector<uint64_t> addresses) {
  if (addresses.size() < 8) return 0;
  std::sort(addresses.begin(), addresses.end());
  uint64_t size = UINT64_MAX;
  for (size_t i = 1; i < addresses.size(); i++) {
    size = std::min(size, addresses[i] - addresses[i - 1]);
  }
  size_t count = 0;
  for (size_t i = 1; i < addresses.size(); i++) {
    if (addresses[i] - addresses[i - 1] == size) count++;
  }
  const bool is_clear = size >= 3 * sizeof(void*) && size <= 128 &&
                        size % sizeof(void*) == 0 && count * 2 > addresses.size();
  return is_clear ? size : 0;
}

// Where in `methods` the ones are that lead to foreign code. `samples` are many
// methods of one class, which show how Android stores methods.
std::vector<jint> FindChangedMethods(JNIEnv* env, jobjectArray methods,
                                     jobjectArray samples) {
  const auto sample_addresses = MethodAddresses(env, samples);
  const auto addresses = MethodAddresses(env, methods);
  const size_t size = MethodSize(sample_addresses);
  std::vector<Mapping> mappings;
  if (size == 0 || !ReadMappings(&mappings)) return {};
  const File memory("/proc/self/mem");
  // The last field of a record is the address of the method's code.
  const auto code_of = [&](uint64_t method,
                           const std::vector<Mapping>& in) -> const Mapping* {
    uintptr_t code = 0;
    if (!ReadMemory(method + size - sizeof(code), &code, sizeof(code), memory)) {
      return nullptr;
    }
    return FindMapping(in, code);
  };
  for (const uint64_t sample : sample_addresses) {
    const Mapping* code = code_of(sample, mappings);
    // This Android version stores methods in another way.
    if (code == nullptr || !code->is_executable) return {};
  }
  const std::vector<Mapping> foreign = FindForeignCode(mappings);
  std::vector<jint> changed;
  for (size_t i = 0; i < addresses.size(); i++) {
    if (code_of(addresses[i], foreign) != nullptr) changed.push_back(static_cast<jint>(i));
  }
  return changed;
}

// Where the linker put each library, and what it made read-only in those of the app.
struct Loaded {
  std::vector<Range> libraries;
  std::vector<Table> tables;
  // The library that this code is in.
  Range own = {0, 0};
  std::vector<Table> own_tables;
};

int AddLoaded(dl_phdr_info* info, size_t, void* data) {
  auto* loaded = static_cast<Loaded*>(data);
  const Range range = RangeOf(*info);
  if (range.end == 0) return 0;
  loaded->libraries.push_back(range);
  const auto here = reinterpret_cast<uintptr_t>(&AddLoaded);
  const bool is_own = here >= range.start && here < range.end;
  if (is_own) loaded->own = range;
  if (!is_own && !IsFromApp(*info)) return 0;
  const uint64_t page_size = sysconf(_SC_PAGESIZE);
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const auto& part = info->dlpi_phdr[i];
    // A library for smaller pages shares some with data that stays writable.
    if (part.p_type == PT_LOAD && part.p_align < page_size) return 0;
  }
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const auto& part = info->dlpi_phdr[i];
    if (part.p_type != PT_GNU_RELRO) continue;
    const Table table = {info->dlpi_addr + part.p_vaddr, part.p_memsz,
                         FileName(info->dlpi_name == nullptr ? "" : info->dlpi_name)};
    loaded->tables.push_back(table);
    if (is_own) loaded->own_tables.push_back(table);
  }
  return 0;
}

// Whether another linker also loads libraries, for apps made for another processor.
bool HasNativeBridge() {
  char value[PROP_VALUE_MAX] = "";
  __system_property_get("ro.dalvik.vm.native.bridge", value);
  return value[0] != '\0' && strcmp(value, "0") != 0;
}

// What is not as Android leaves it. False if the memory cannot be read.
bool FindMemoryChanges(std::vector<std::string>* changes) {
  Loaded loaded;
  dl_iterate_phdr(AddLoaded, &loaded);
  std::vector<Mapping> mappings;
  if (!ReadMappings(&mappings) || loaded.own.end == 0) return false;
  for (const auto& name : FindWritableCode(mappings)) {
    changes->push_back("writableCode:" + name);
  }

  auto hidden = FindHiddenLibraries(mappings, loaded.libraries);
  if (!hidden.empty() && !HasNativeBridge()) {
    // A library can come or go between the two lists, so look twice.
    Loaded again;
    dl_iterate_phdr(AddLoaded, &again);
    std::vector<Mapping> now;
    if (!ReadMappings(&now)) return false;
    const auto still = FindHiddenLibraries(now, again.libraries);
    for (const auto& name : hidden) {
      if (std::find(still.begin(), still.end(), name) != still.end()) {
        changes->push_back("hidden:" + name);
      }
    }
  }

  const uint64_t page_size = sysconf(_SC_PAGESIZE);
  for (const auto& table : loaded.tables) {
    // Only whole pages: the last one can also have other data.
    const Range range = {table.start / page_size * page_size,
                         (table.start + table.size) / page_size * page_size};
    if (range.start < range.end && IsWritableAgain(range, mappings)) {
      AddOnce("writableTable:" + table.library, changes);
    }
  }

  const File memory("/proc/self/mem");
  for (const auto& table : loaded.own_tables) {
    std::vector<uintptr_t> values(table.size / sizeof(uintptr_t));
    if (!ReadMemory(table.start, values.data(), values.size() * sizeof(uintptr_t),
                    memory)) {
      return false;
    }
    if (std::any_of(values.begin(), values.end(), [&](uintptr_t value) {
          return IsUnexpectedCode(value, loaded.own, mappings);
        })) {
      AddOnce("import:app_security_handler", changes);
    }
  }
  return true;
}

// Where each entry of a folder such as /proc/self/fd points to, or its name if it
// is not a link.
bool ReadFolder(const char* path, std::vector<std::string>* entries) {
  struct Entry {
    uint64_t inode;
    int64_t offset;
    uint16_t size;
    uint8_t type;
    char name[1];
  };
  const File folder(path, O_DIRECTORY);
  if (!folder.IsOpen()) return false;
  alignas(8) char buffer[4096];
  while (true) {
    const long count =
        Call(__NR_getdents64, folder.descriptor(), Address(buffer), sizeof(buffer));
    if (count < 0) return false;
    if (count == 0) return true;
    for (long position = 0; position < count;) {
      const auto* entry = reinterpret_cast<const Entry*>(buffer + position);
      // The kernel never does this. It would read the same entry for ever.
      if (entry->size == 0) return false;
      position += entry->size;
      const char* name = buffer + position - entry->size + offsetof(Entry, name);
      if (name[0] == '.') continue;
      char target[512];
      const long length = Call(__NR_readlinkat, folder.descriptor(), Address(name),
                               Address(target), sizeof(target));
      entries->emplace_back(length >= 0 ? std::string(target, length)
                                        : std::string(name));
    }
  }
}

// False if there is no such property, or if apps may not read it.
bool ReadProperty(const char* name, std::string* value) {
  const prop_info* property = __system_property_find(name);
  if (property == nullptr) return false;
  __system_property_read_callback(
      property,
      [](void* result, const char*, const char* text, uint32_t) {
        *static_cast<std::string*>(result) = text;
      },
      value);
  return true;
}

std::string ToString(JNIEnv* env, jstring value) {
  const char* chars = env->GetStringUTFChars(value, nullptr);
  if (chars == nullptr) return {};
  std::string result(chars);
  env->ReleaseStringUTFChars(value, chars);
  return result;
}

jbyteArray ToBytes(JNIEnv* env, const std::string& value) {
  jbyteArray bytes = env->NewByteArray(static_cast<jsize>(value.size()));
  if (bytes != nullptr) {
    env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(value.size()),
                            reinterpret_cast<const jbyte*>(value.data()));
  }
  return bytes;
}

// As bytes, because a file name does not have to be valid text.
jbyteArray ToLines(JNIEnv* env, const std::vector<std::string>& values) {
  std::string lines;
  for (const auto& value : values) lines.append(value).push_back('\n');
  return ToBytes(env, lines);
}

jboolean NativeExists(JNIEnv* env, jobject, jstring path) {
  return Call(__NR_faccessat, AT_FDCWD, Address(ToString(env, path).c_str()),
              F_OK) == 0;
}

jbyteArray NativeRead(JNIEnv* env, jobject, jstring path) {
  std::string content;
  return ReadAll(ToString(env, path).c_str(), &content) ? ToBytes(env, content)
                                                        : nullptr;
}

jlong NativeFileSize(JNIEnv* env, jobject, jstring path) {
  const File file(ToString(env, path).c_str());
  return file.IsOpen() ? file.Size() : -1;
}

jbyteArray NativeReadAt(JNIEnv* env, jobject, jstring path,
                                                 jlong offset, jint size) {
  if (offset < 0 || size < 0) return nullptr;
  const File file(ToString(env, path).c_str());
  std::string content(size, '\0');
  return file.IsOpen() && file.ReadAt(&content[0], size, offset)
             ? ToBytes(env, content)
             : nullptr;
}

jbyteArray NativeFolder(JNIEnv* env, jobject,
                                                 jstring path) {
  std::vector<std::string> entries;
  return ReadFolder(ToString(env, path).c_str(), &entries) ? ToLines(env, entries)
                                                           : nullptr;
}

jbyteArray NativeProperty(JNIEnv* env, jobject,
                                                   jstring name) {
  std::string value;
  return ReadProperty(ToString(env, name).c_str(), &value) ? ToBytes(env, value)
                                                           : nullptr;
}

jbyteArray NativeModifiedCode(JNIEnv* env, jobject) {
  std::vector<std::string> names;
  std::vector<std::string> unchecked;
  if (!FindModifiedCode({"libc.so", "libart.so"}, &names, &unchecked)) return nullptr;
  for (const auto& name : unchecked) names.push_back("?" + name);
  return ToLines(env, names);
}

jboolean NativeHasLibraryInMemory(JNIEnv*, jobject) {
  return HasLibraryInMemory();
}

jbyteArray NativeChangedTables(JNIEnv* env, jobject) {
  std::vector<std::string> names;
  return FindChangedTables(&names) ? ToLines(env, names) : nullptr;
}

jbyteArray NativeMemoryChanges(JNIEnv* env, jobject) {
  std::vector<std::string> changes;
  return FindMemoryChanges(&changes) ? ToLines(env, changes) : nullptr;
}

jintArray NativeChangedMethods(JNIEnv* env, jobject,
                                                        jobjectArray methods,
                                                        jobjectArray samples) {
  const auto changed = FindChangedMethods(env, methods, samples);
  jintArray result = env->NewIntArray(static_cast<jsize>(changed.size()));
  if (result != nullptr) {
    env->SetIntArrayRegion(result, 0, static_cast<jsize>(changed.size()),
                           changed.data());
  }
  return result;
}

// Another library can register its own functions for the native methods of this
// package. `methods` are those, and `samples` are as in FindChangedMethods.
jboolean NativeHasOtherTargets(JNIEnv* env, jobject, jobjectArray methods,
                               jobjectArray samples);

#define TEXT "Ljava/lang/String;"

const JNINativeMethod kMethods[] = {
    {"nativeExists", "(" TEXT ")Z", reinterpret_cast<void*>(NativeExists)},
    {"nativeRead", "(" TEXT ")[B", reinterpret_cast<void*>(NativeRead)},
    {"nativeFileSize", "(" TEXT ")J", reinterpret_cast<void*>(NativeFileSize)},
    {"nativeReadAt", "(" TEXT "JI)[B", reinterpret_cast<void*>(NativeReadAt)},
    {"nativeFolder", "(" TEXT ")[B", reinterpret_cast<void*>(NativeFolder)},
    {"nativeProperty", "(" TEXT ")[B", reinterpret_cast<void*>(NativeProperty)},
    {"nativeModifiedCode", "()[B", reinterpret_cast<void*>(NativeModifiedCode)},
    {"nativeHasLibraryInMemory", "()Z",
     reinterpret_cast<void*>(NativeHasLibraryInMemory)},
    {"nativeChangedTables", "()[B", reinterpret_cast<void*>(NativeChangedTables)},
    {"nativeMemoryChanges", "()[B", reinterpret_cast<void*>(NativeMemoryChanges)},
    {"nativeHasOtherTargets",
     "([Ljava/lang/reflect/Method;[Ljava/lang/reflect/Method;)Z",
     reinterpret_cast<void*>(NativeHasOtherTargets)},
    {"nativeChangedMethods",
     "([Ljava/lang/reflect/Method;[Ljava/lang/reflect/Method;)[I",
     reinterpret_cast<void*>(NativeChangedMethods)},
};

jboolean NativeHasOtherTargets(JNIEnv* env, jobject, jobjectArray methods,
                               jobjectArray samples) {
  const auto addresses = MethodAddresses(env, methods);
  const size_t size = MethodSize(MethodAddresses(env, samples));
  std::vector<Mapping> mappings;
  if (size == 0 || addresses.empty() || !ReadMappings(&mappings)) return false;
  const File memory("/proc/self/mem");
  size_t others = 0;
  for (const uint64_t method : addresses) {
    // The field before the last one is the function of a native method.
    uintptr_t target = 0;
    if (!ReadMemory(method + size - 2 * sizeof(target), &target, sizeof(target), memory)) {
      return false;
    }
    if (std::any_of(std::begin(kMethods), std::end(kMethods), [&](const auto& own) {
          return reinterpret_cast<uintptr_t>(own.fnPtr) == target;
        })) {
      continue;
    }
    const Mapping* code = FindMapping(mappings, target);
    // This Android version stores methods in another way.
    if (code == nullptr || !code->is_executable) return false;
    others++;
  }
  return others > 0;
}

}  // namespace

// Registered here, so that the library does not export the functions by their names.
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  JNIEnv* env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
    return JNI_ERR;
  }
  jclass probe =
      env->FindClass("com/appsecurity/app_security_handler/threats/NativeProbe");
  // Java then reads the system itself, see NativeProbe.create.
  if (probe == nullptr ||
      env->RegisterNatives(probe, kMethods, std::size(kMethods)) != JNI_OK) {
    return JNI_ERR;
  }
  return JNI_VERSION_1_6;
}

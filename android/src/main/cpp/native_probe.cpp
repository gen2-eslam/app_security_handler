// Reads the system with direct system calls, and finds code that was changed in
// memory.
//
// Hooking tools often replace the functions of Java and libc that read files, to
// hide themselves. A direct system call does not go through those functions.

#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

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

struct Mapping {
  uint64_t start;
  uint64_t end;
  uint64_t offset;
  bool is_executable;
  std::string path;

  // A file that can still be read, unlike "/memfd:jit-cache (deleted)".
  bool HasFile() const {
    return !path.empty() && path[0] == '/' && path.rfind("/dev/", 0) != 0 &&
           path.rfind("/memfd:", 0) != 0 &&
           path.find(" (deleted)") == std::string::npos;
  }
};

bool ReadMappings(std::vector<Mapping>* mappings) {
  std::string maps;
  if (!ReadAll("/proc/self/maps", &maps)) return false;
  size_t position = 0;
  while (position < maps.size()) {
    size_t end = maps.find('\n', position);
    if (end == std::string::npos) end = maps.size();
    const std::string line = maps.substr(position, end - position);
    position = end + 1;

    unsigned long long from, to, offset;
    char access[5] = "";
    int path = 0;
    if (sscanf(line.c_str(), "%llx-%llx %4s %llx %*s %*s %n", &from, &to, access,
               &offset, &path) < 4) {
      continue;
    }
    mappings->push_back({from, to, offset, access[2] == 'x',
                         path > 0 ? line.substr(path) : std::string()});
  }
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

std::string FileName(const std::string& path) {
  return path.substr(path.rfind('/') + 1);
}

// Whether the code in memory differs from its file.
bool IsModified(const Mapping& mapping, size_t page_size, const File& pagemap,
                const File& memory) {
  const File file(mapping.path.c_str());
  if (!file.IsOpen()) return false;
  const size_t count = (mapping.end - mapping.start) / page_size;
  std::vector<uint64_t> pages(count);
  const bool has_pages =
      pagemap.IsOpen() &&
      pagemap.ReadAt(pages.data(), count * sizeof(uint64_t),
                     mapping.start / page_size * sizeof(uint64_t));
  std::vector<uint8_t> now(page_size);
  std::vector<uint8_t> original(page_size);
  for (size_t i = 0; i < count; i++) {
    // Without the page map, compare everything. That is slow but correct.
    if (has_pages && !IsPrivateCopy(pages[i])) continue;
    const uint64_t distance = i * page_size;
    if (!ReadMemory(mapping.start + distance, now.data(), page_size, memory) ||
        !file.ReadAt(original.data(), page_size, mapping.offset + distance)) {
      continue;
    }
    if (memcmp(now.data(), original.data(), page_size) != 0) return true;
  }
  return false;
}

// Whether other memory took the place of a part of this file's code: the code goes
// on after `next` pages as if they were still there.
bool IsReplacedAfter(const std::vector<Mapping>& mappings, size_t index) {
  const Mapping& first = mappings[index];
  uint64_t end = first.end;
  for (size_t i = index + 1; i < mappings.size(); i++) {
    const Mapping& next = mappings[i];
    if (next.start != end) return false;
    if (next.path == first.path) {
      return i > index + 1 && next.is_executable &&
             next.offset - first.offset == next.start - first.start;
    }
    if (next.HasFile() || !next.is_executable) return false;
    end = next.end;
  }
  return false;
}

bool FindModifiedCode(std::vector<std::string>* names) {
  std::vector<Mapping> mappings;
  if (!ReadMappings(&mappings)) return false;
  const size_t page_size = sysconf(_SC_PAGESIZE);
  const File pagemap("/proc/self/pagemap");
  const File memory("/proc/self/mem");
  for (size_t i = 0; i < mappings.size(); i++) {
    const Mapping& mapping = mappings[i];
    if (!mapping.is_executable || !mapping.HasFile()) continue;
    const std::string name = FileName(mapping.path);
    if (std::find(names->begin(), names->end(), name) != names->end()) continue;
    if (IsReplacedAfter(mappings, i) ||
        IsModified(mapping, page_size, pagemap, memory)) {
      names->push_back(name);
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

}  // namespace

#define PROBE(name) \
  Java_com_appsecurity_app_1security_1handler_threats_NativeProbe_##name

extern "C" {

JNIEXPORT jboolean JNICALL PROBE(nativeExists)(JNIEnv* env, jobject, jstring path) {
  return Call(__NR_faccessat, AT_FDCWD, Address(ToString(env, path).c_str()),
              F_OK) == 0;
}

JNIEXPORT jbyteArray JNICALL PROBE(nativeRead)(JNIEnv* env, jobject, jstring path) {
  std::string content;
  return ReadAll(ToString(env, path).c_str(), &content) ? ToBytes(env, content)
                                                        : nullptr;
}

JNIEXPORT jbyteArray JNICALL PROBE(nativeFolder)(JNIEnv* env, jobject,
                                                 jstring path) {
  std::vector<std::string> entries;
  return ReadFolder(ToString(env, path).c_str(), &entries) ? ToLines(env, entries)
                                                           : nullptr;
}

JNIEXPORT jbyteArray JNICALL PROBE(nativeModifiedCode)(JNIEnv* env, jobject) {
  std::vector<std::string> names;
  return FindModifiedCode(&names) ? ToLines(env, names) : nullptr;
}

}  // extern "C"

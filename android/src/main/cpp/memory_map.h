// Judges the list of this process's memory, without reading the memory itself.
//
// It needs nothing from Android, so that the tests can run it on a computer, see
// android/src/test/cpp.

#pragma once

#include <stdint.h>
#include <stdio.h>

#include <algorithm>
#include <string>
#include <vector>

struct Mapping {
  uint64_t start;
  uint64_t end;
  uint64_t offset;
  bool is_writable;
  bool is_executable;
  std::string path;

  // A file that can still be read, unlike "/memfd:jit-cache (deleted)".
  bool HasFile() const {
    return !path.empty() && path[0] == '/' && path.rfind("/dev/", 0) != 0 &&
           path.rfind("/memfd:", 0) != 0 &&
           path.find(" (deleted)") == std::string::npos;
  }
};

// The lines of /proc/self/maps. A line that makes no sense is left out.
inline std::vector<Mapping> ParseMappings(const std::string& maps) {
  std::vector<Mapping> mappings;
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
               &offset, &path) < 4 ||
        from >= to) {
      continue;
    }
    mappings.push_back({from, to, offset, access[1] == 'w', access[2] == 'x',
                        path > 0 ? line.substr(path) : std::string()});
  }
  return mappings;
}

inline std::string FileName(const std::string& path) {
  return path.substr(path.rfind('/') + 1);
}

inline void AddOnce(const std::string& name, std::vector<std::string>* names) {
  if (std::find(names->begin(), names->end(), name) == names->end()) names->push_back(name);
}

// Whether other memory took the place of a part of this file's code: the code goes
// on after `next` pages as if they were still there.
inline bool IsReplacedAfter(const std::vector<Mapping>& mappings, size_t index) {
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

// Code that belongs to no file, and code from the folders of root tools. Java's own
// compiler also makes code in memory, but always under these names.
inline bool IsForeignCode(const Mapping& mapping) {
  if (!mapping.is_executable) return false;
  const std::string& path = mapping.path;
  if (path.rfind("/data/adb/", 0) == 0 || path.rfind("/data/local/tmp/", 0) == 0) {
    return true;
  }
  for (const char* name : {"jit-cache", "jit-code-cache", "jit-zygote-cache"}) {
    if (path.find(name) != std::string::npos) return false;
  }
  // Such as [vdso], which is from the kernel.
  if (path[0] == '[' && path.rfind("[anon", 0) != 0) return false;
  return !mapping.HasFile();
}

struct Range {
  uint64_t start;
  uint64_t end;
};

inline const Mapping* FindMapping(const std::vector<Mapping>& mappings, uint64_t address) {
  // The mappings are in order.
  auto next = std::upper_bound(
      mappings.begin(), mappings.end(), address,
      [](uint64_t value, const Mapping& mapping) { return value < mapping.start; });
  if (next == mappings.begin()) return nullptr;
  --next;
  return address < next->end ? &*next : nullptr;
}

// A library whose file was removed after loading. That also happens when Google Play
// services updates a part that this app has open.
inline bool IsRemovedLibrary(const Mapping& mapping) {
  return !mapping.path.empty() && mapping.path[0] == '/' &&
         mapping.path.rfind("/memfd:", 0) != 0 && mapping.path.rfind("/dev/", 0) != 0 &&
         mapping.path.rfind("/data/adb/", 0) != 0 &&
         mapping.path.rfind("/data/local/tmp/", 0) != 0 &&
         mapping.path.find(" (deleted)") != std::string::npos;
}

// The libraries whose code can be written to. Android never leaves it like that, and
// Java's compiler uses memory without a file.
inline std::vector<std::string> FindWritableCode(const std::vector<Mapping>& mappings) {
  std::vector<std::string> names;
  for (const auto& mapping : mappings) {
    if (mapping.is_executable && mapping.is_writable &&
        (mapping.HasFile() || IsRemovedLibrary(mapping))) {
      AddOnce(FileName(mapping.path), &names);
    }
  }
  return names;
}

inline bool IsInside(const Mapping& mapping, const Range& range) {
  return mapping.start >= range.start && mapping.end <= range.end;
}

// The libraries that run but are not in `loaded`, which has all that the linker knows.
// Java's own files also have code, and Java loads them itself.
inline std::vector<std::string> FindHiddenLibraries(const std::vector<Mapping>& mappings,
                                                    const std::vector<Range>& loaded) {
  std::vector<std::string> names;
  for (const auto& mapping : mappings) {
    if (!mapping.is_executable || !mapping.HasFile()) continue;
    const std::string name = FileName(mapping.path);
    const auto ends_with = [&](const std::string& end) {
      return name.size() >= end.size() &&
             name.compare(name.size() - end.size(), end.size(), end) == 0;
    };
    if (!ends_with(".so") && !ends_with(".apk")) continue;
    const bool is_known = std::any_of(
        loaded.begin(), loaded.end(),
        [&](const Range& range) { return IsInside(mapping, range); });
    if (!is_known) AddOnce(name, &names);
  }
  return names;
}

// Whether a part of `range`, which the linker made read-only, can be written to again.
inline bool IsWritableAgain(const Range& range, const std::vector<Mapping>& mappings) {
  return std::any_of(mappings.begin(), mappings.end(), [&](const Mapping& mapping) {
    return mapping.is_writable && mapping.start < range.end && mapping.end > range.start;
  });
}

// Whether Android has its own libraries here, which an app cannot change.
inline bool IsSystemPath(const std::string& path) {
  for (const char* folder :
       {"/system/", "/apex/", "/vendor/", "/system_ext/", "/product/", "/odm/"}) {
    if (path.rfind(folder, 0) == 0) return true;
  }
  return path[0] == '[' && path.rfind("[anon", 0) != 0;
}

// Whether `address` is code that is neither in `own` nor from Android. Data is not.
inline bool IsUnexpectedCode(uint64_t address, const Range& own,
                             const std::vector<Mapping>& mappings) {
  if (address >= own.start && address < own.end) return false;
  const Mapping* target = FindMapping(mappings, address);
  return target != nullptr && target->is_executable && !IsSystemPath(target->path);
}

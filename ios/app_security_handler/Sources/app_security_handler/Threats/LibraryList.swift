import Darwin
import MachO

/// Compares the two lists that the loader has of the libraries in this process.
///
/// Tools that hide a jailbreak change what the functions for apps answer. The
/// loader's own list, which is for debuggers, still has everything.
enum LibraryList {
  static func hidden() -> [String] {
    // A library can come or go between the two lists, so look twice.
    let first = missing()
    return first.isEmpty ? [] : missing().filter(first.contains)
  }

  private static func missing() -> [String] {
    let all = loaderList()
    let listed = Set(
      (0..<_dyld_image_count()).compactMap { index in
        _dyld_get_image_header(index).map { UInt(bitPattern: $0) }
      })
    return all.filter { !listed.contains($0.address) }.map(\.name)
      // The loader itself is only in its own list.
      .filter { !["dyld", "dyld_sim"].contains($0) }
  }

  private static func loaderList() -> [(address: UInt, name: String)] {
    var info = task_dyld_info()
    var count = mach_msg_type_number_t(
      MemoryLayout<task_dyld_info>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &info) {
      $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(TASK_DYLD_INFO), $0, &count)
      }
    }
    guard result == KERN_SUCCESS,
      let list = UnsafePointer<dyld_all_image_infos>(bitPattern: UInt(info.all_image_info_addr)),
      // Nil while the loader changes it.
      let images = list.pointee.infoArray
    else { return [] }
    return (0..<Int(list.pointee.infoArrayCount)).compactMap { index in
      guard let header = images[index].imageLoadAddress else { return nil }
      let path = images[index].imageFilePath.map { String(cString: $0) } ?? ""
      return (UInt(bitPattern: header), path.split(separator: "/").last.map(String.init) ?? "")
    }
  }
}

enum ThreadList {
  static func names() -> [String] {
    var threads: thread_act_array_t?
    var count: mach_msg_type_number_t = 0
    guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS, let threads else {
      return []
    }
    defer {
      vm_deallocate(
        mach_task_self_, vm_address_t(UInt(bitPattern: threads)),
        vm_size_t(Int(count) * MemoryLayout<thread_act_t>.stride))
    }
    return (0..<Int(count)).compactMap { index in
      defer { mach_port_deallocate(mach_task_self_, threads[index]) }
      var info = thread_extended_info()
      var size = mach_msg_type_number_t(
        MemoryLayout<thread_extended_info>.size / MemoryLayout<natural_t>.size)
      let result = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(size)) {
          thread_info(threads[index], thread_flavor_t(THREAD_EXTENDED_INFO), $0, &size)
        }
      }
      guard result == KERN_SUCCESS else { return nil }
      return withUnsafeBytes(of: info.pth_name) {
        String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
      }
    }
  }
}

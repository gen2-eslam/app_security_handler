import Darwin

/// Finds code in memory that does not come from a file, which hooking tools need.
///
/// This does not depend on the name of a tool. The kernel tells for each page
/// whether it still comes from its file, or whether something wrote to it.
enum CodeScanner {
  /// The changed libraries, and `generated` for code outside any library.
  ///
  /// Nil if the memory cannot be read.
  static func scan() -> [String]? {
    var names: [String] = []
    var address: vm_address_t = 0
    var depth: natural_t = 0
    var hasRegions = false
    while true {
      var size: vm_size_t = 0
      var info = vm_region_submap_info_64()
      var count = mach_msg_type_number_t(
        MemoryLayout<vm_region_submap_info_64>.size / MemoryLayout<natural_t>.size)
      let result = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
          vm_region_recurse_64(mach_task_self_, &address, &size, &depth, $0, &count)
        }
      }
      guard result == KERN_SUCCESS else { break }
      hasRegions = true
      if info.is_submap != 0 {
        // Look inside, for example at the libraries that all apps share.
        depth += 1
        continue
      }
      if info.protection & VM_PROT_EXECUTE != 0, info.external_pager == 0,
        let page = firstWrittenPage(from: address, size: size)
      {
        let name = libraryName(at: page) ?? "generated"
        if !names.contains(name) { names.append(name) }
      }
      address += size
    }
    return hasRegions ? names : nil
  }

  /// Whether code at this address was made in memory. False for data.
  static func isGenerated(_ address: vm_address_t) -> Bool {
    var start = address
    var size: vm_size_t = 0
    var depth: natural_t = 100
    var info = vm_region_submap_info_64()
    var count = mach_msg_type_number_t(
      MemoryLayout<vm_region_submap_info_64>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &info) {
      $0.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
        vm_region_recurse_64(mach_task_self_, &start, &size, &depth, $0, &count)
      }
    }
    // The answer is the next region if there is none at the address.
    guard result == KERN_SUCCESS, start <= address,
      info.protection & VM_PROT_EXECUTE != 0, info.external_pager == 0
    else { return false }
    let page = address & ~vm_address_t(vm_page_size - 1)
    return firstWrittenPage(from: page, size: vm_page_size) != nil
  }

  private static func firstWrittenPage(from start: vm_address_t, size: vm_size_t) -> vm_address_t? {
    stride(from: start, to: start + size, by: Int(vm_page_size)).first { page in
      var flags: integer_t = 0
      var references: integer_t = 0
      guard vm_map_page_query(mach_task_self_, page, &flags, &references) == KERN_SUCCESS else {
        return false
      }
      return flags & VM_PAGE_QUERY_PAGE_DIRTY != 0 && flags & VM_PAGE_QUERY_PAGE_EXTERNAL == 0
    }
  }

  private static func libraryName(at address: vm_address_t) -> String? {
    var info = Dl_info()
    guard dladdr(UnsafeRawPointer(bitPattern: address), &info) != 0, let path = info.dli_fname
    else { return nil }
    return String(cString: path).split(separator: "/").last.map(String.init)
  }
}

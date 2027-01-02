import Darwin
import Foundation
import MachO

#if canImport(app_security_handler_native)
  import app_security_handler_native
#endif

/// Finds memory that lost its protection, and functions of this package that lead elsewhere.
///
/// It only reads what the kernel and the loader say about this process.
enum MemoryScanner {
  /// Nil if the memory cannot be read.
  static func changes() -> [String]? {
    guard let code = writableCode() else { return nil }
    return code.map { "writableCode:\($0)" }
      + writableTables(in: Bundle.main.bundlePath).map { "writableTable:\($0)" }
      + changedImports(imports).map { "import:\($0)" }
  }

  /// The libraries whose code can be written to. Code outside any library is left out:
  /// Flutter has such memory in debug builds.
  private static func writableCode() -> [String]? {
    var names: [String] = []
    var address: vm_address_t = 0
    var depth: natural_t = 0
    while true {
      var size: vm_size_t = 0
      let (result, info) = CodeScanner.region(from: &address, size: &size, depth: &depth)
      guard result == KERN_SUCCESS else {
        // The kernel says this after the last region.
        return result == KERN_INVALID_ADDRESS && address > 0 ? names : nil
      }
      if info.is_submap != 0 {
        depth += 1
        continue
      }
      let both = VM_PROT_EXECUTE | VM_PROT_WRITE
      if info.protection & both == both, let name = CodeScanner.libraryName(at: address),
        !names.contains(name)
      {
        names.append(name)
      }
      address += size
    }
  }

  /// The app's own libraries whose tables can be written to. The loader makes them read-only.
  private static func writableTables(in bundlePath: String) -> [String] {
    let folder = FunctionScanner.withoutPrivate(bundlePath) + "/"
    return (0..<_dyld_image_count()).compactMap { index in
      guard let name = _dyld_get_image_name(index).map({ String(cString: $0) }),
        FunctionScanner.withoutPrivate(name).hasPrefix(folder),
        let header = _dyld_get_image_header(index)
      else { return nil }
      let slide = _dyld_get_image_vmaddr_slide(index)
      let isWritable = readOnlySegments(of: header).contains { segment in
        isAnyWritable(
          from: vm_address_t(UInt(segment.vmaddr) &+ UInt(bitPattern: slide)),
          size: vm_size_t(segment.vmsize))
      }
      return isWritable ? name.split(separator: "/").last.map(String.init) : nil
    }
  }

  private static func readOnlySegments(of header: UnsafePointer<mach_header>)
    -> [segment_command_64]
  {
    var segments: [segment_command_64] = []
    var command = UnsafeRawPointer(header) + MemoryLayout<mach_header_64>.size
    for _ in 0..<header.pointee.ncmds {
      let info = command.loadUnaligned(as: load_command.self)
      if info.cmd == UInt32(LC_SEGMENT_64) {
        let segment = command.loadUnaligned(as: segment_command_64.self)
        if segment.flags & UInt32(SG_READ_ONLY) != 0 { segments.append(segment) }
      }
      command += Int(info.cmdsize)
    }
    return segments
  }

  static func isAnyWritable(from start: vm_address_t, size: vm_size_t) -> Bool {
    var address = start
    while address < start + size {
      var length: vm_size_t = 0
      var depth: natural_t = 100
      let (result, info) = CodeScanner.region(from: &address, size: &length, depth: &depth)
      guard result == KERN_SUCCESS, address < start + size else { return false }
      if info.protection & VM_PROT_WRITE != 0 { return true }
      address += length
    }
    return false
  }

  /// The functions that the scans need, as this package sees them.
  static var imports: [(name: String, address: UnsafeRawPointer)] {
    var all: [(String, UnsafeRawPointer)] = []
    var name: UnsafePointer<CChar>?
    while let address = ash_import(Int32(all.count), &name), let name {
      all.append((String(cString: name), address))
    }
    return all
  }

  /// Those that are not in a library of iOS. Another library in the app can replace them, also
  /// an honest one.
  static func changedImports(_ imports: [(name: String, address: UnsafeRawPointer)]) -> [String] {
    imports.filter { _, address in
      var info = Dl_info()
      guard dladdr(address, &info) != 0, let path = info.dli_fname else { return true }
      return !isSystemLibrary(String(cString: path))
    }.map(\.name)
  }

  static func isSystemLibrary(_ path: String) -> Bool {
    if FunctionScanner.isFromJailbreak(path) { return false }
    #if targetEnvironment(simulator)
      // The Mac keeps the libraries of the Simulator in a folder of its own.
      return path.contains("/usr/lib/")
    #else
      // iOS keeps its libraries in one shared file, where a jailbreak cannot add any.
      return _dyld_shared_cache_contains_path(path)
    #endif
  }
}

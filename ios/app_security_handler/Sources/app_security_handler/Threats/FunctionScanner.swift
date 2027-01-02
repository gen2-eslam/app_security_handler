import Darwin
import Foundation
import MachO
import ObjectiveC

/// Finds functions that were replaced without a change to their code.
///
/// Many SDKs replace functions for good reasons. So a function only counts if it
/// now leads to a library of a jailbreak, or to code that was made in memory.
enum FunctionScanner {
  /// Methods that hooking tools often replace, to hide or to get past a check.
  private static let methods = [
    ("NSFileManager", "fileExistsAtPath:"),
    ("NSFileManager", "contentsOfDirectoryAtPath:error:"),
    ("NSBundle", "bundleIdentifier"),
    ("NSProcessInfo", "environment"),
    ("UIApplication", "canOpenURL:"),
    ("LAContext", "canEvaluatePolicy:error:"),
    ("LAContext", "evaluatePolicy:localizedReason:reply:"),
    ("DCAppAttestService", "isSupported"),
  ]

  /// The changed function tables, such as `table:Runner`, and methods, such as
  /// `method:NSBundle.bundleIdentifier`.
  static func scan() -> [String] {
    changedTables(in: Bundle.main.bundlePath) + changedMethods()
  }

  private static func changedMethods() -> [String] {
    methods.compactMap { className, name in
      guard let type = objc_getClass(className) as? AnyClass,
        let method = class_getInstanceMethod(type, sel_registerName(name)),
        isReplaced(UInt(bitPattern: method_getImplementation(method)))
      else { return nil }
      return "method:\(className).\(name)"
    }
  }

  /// Each library calls the functions of other libraries through a table.
  private static func changedTables(in bundlePath: String) -> [String] {
    let folder = withoutPrivate(bundlePath) + "/"
    var known: [UInt: Bool] = [:]
    return (0..<_dyld_image_count()).compactMap { index in
      guard let name = _dyld_get_image_name(index).map({ String(cString: $0) }),
        withoutPrivate(name).hasPrefix(folder), let header = _dyld_get_image_header(index)
      else { return nil }
      let slide = _dyld_get_image_vmaddr_slide(index)
      let isChanged = pointerTables(of: header, slide: slide).contains { table in
        table.contains { address in
          if let answer = known[address] { return answer }
          let answer = address != 0 && isReplaced(address)
          known[address] = answer
          return answer
        }
      }
      return isChanged ? "table:\(name.split(separator: "/").last ?? "")" : nil
    }
  }

  private static func pointerTables(of header: UnsafePointer<mach_header>, slide: Int)
    -> [UnsafeBufferPointer<UInt>]
  {
    var tables: [UnsafeBufferPointer<UInt>] = []
    var command = UnsafeRawPointer(header) + MemoryLayout<mach_header_64>.size
    for _ in 0..<header.pointee.ncmds {
      let info = command.loadUnaligned(as: load_command.self)
      if info.cmd == UInt32(LC_SEGMENT_64) {
        let segment = command.loadUnaligned(as: segment_command_64.self)
        for number in 0..<Int(segment.nsects) {
          let section = command.loadUnaligned(
            fromByteOffset: MemoryLayout<segment_command_64>.size + number
              * MemoryLayout<section_64>.size, as: section_64.self)
          let type = Int32(section.flags & UInt32(SECTION_TYPE))
          guard type == S_NON_LAZY_SYMBOL_POINTERS || type == S_LAZY_SYMBOL_POINTERS else {
            continue
          }
          tables.append(
            UnsafeBufferPointer(
              start: UnsafePointer(bitPattern: UInt(section.addr) &+ UInt(bitPattern: slide)),
              count: Int(section.size) / MemoryLayout<UInt>.size))
        }
      }
      command += Int(info.cmdsize)
    }
    return tables
  }

  private static func isReplaced(_ address: UInt) -> Bool {
    var info = Dl_info()
    guard dladdr(UnsafeRawPointer(bitPattern: address), &info) != 0, let path = info.dli_fname
    else { return CodeScanner.isGenerated(vm_address_t(address)) }
    return isFromJailbreak(String(cString: path))
  }

  /// `/var` is a link to `/private/var`, and iOS uses both names.
  static func withoutPrivate(_ path: String) -> String {
    path.hasPrefix("/private/") ? String(path.dropFirst("/private".count)) : path
  }

  /// Where no app and no part of iOS has libraries.
  static func isFromJailbreak(_ path: String, onMac: Bool = isMac) -> Bool {
    let path = withoutPrivate(path)
    #if targetEnvironment(simulator)
      // Where the Mac keeps the libraries of iOS 27 and later.
      if path.hasPrefix("/var/run/com.apple.security.cryptexd/") { return false }
    #endif
    // A Mac can also run the app itself from a folder in /var.
    if onMac && path.hasPrefix("/var/") { return false }
    // roothide keeps its libraries next to the apps.
    if path.contains("/.jbroot-") { return true }
    if path.hasPrefix("/var/") { return !path.hasPrefix("/var/containers/Bundle/") }
    if path.hasPrefix("/preboot/") { return !path.hasPrefix("/preboot/Cryptexes/") }
    return [
      "/cores/", "/Library/MobileSubstrate/", "/Library/TweakInject/", "/Library/Frameworks/CydiaSubstrate",
      "/usr/lib/TweakInject/", "/usr/lib/frida/", "/usr/lib/substrate/",
    ].contains(where: path.hasPrefix)
  }
}

import Darwin
import Foundation
import MachO

// CocoaPods puts everything in one module.
#if canImport(app_security_handler_native)
  import app_security_handler_native
#endif

/// Keeps the answer of a slow scan for a moment.
final class Recent<T> {
  private let maxAge: UInt64
  private let now: () -> UInt64
  private let scan: () -> T
  private var last: (time: UInt64, value: T)?

  init(
    maxAge: UInt64 = NSEC_PER_SEC,
    now: @escaping () -> UInt64 = { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) },
    _ scan: @escaping () -> T
  ) {
    self.maxAge = maxAge
    self.now = now
    self.scan = scan
  }

  func get() -> T {
    // From the start of the scan, because the memory can change while it runs.
    let time = now()
    if let last, time - last.time < maxAge { return last.value }
    let value = scan()
    last = (time, value)
    return value
  }
}

/// What the checks read from the system. Tests replace it.
struct ProcessProbe {
  /// Asks the kernel directly.
  var exists: (String) -> Bool = { ash_file_exists($0) }

  /// Asks through the system library, where a tool that hides files can change the answer.
  ///
  /// `access`, because Apple wants a declared reason for `stat`.
  var existsInLibrary: (String) -> Bool = { access($0, F_OK) == 0 }

  var loadedLibraries: () -> [String] = {
    (0..<_dyld_image_count()).compactMap { _dyld_get_image_name($0).map { String(cString: $0) } }
  }

  /// Libraries that the loader has but leaves out of the list that apps get, or nil if that
  /// cannot be checked.
  var hiddenLibraries: () -> [String]? = LibraryList.hidden

  var threadNames: () -> [String]? = ThreadList.names

  /// Whether iOS mounted its own files so that they can be changed. It never does. Nil if the
  /// mounts cannot be read.
  var isSystemWritable: () -> Bool? = {
    volumes()?.contains { $0.folder == "/" && !$0.isReadOnly }
  }

  /// Whether something is mounted over the libraries of iOS. Some jailbreaks do that.
  /// Nil if the mounts cannot be read.
  var isLibraryFolderCovered: () -> Bool? = {
    volumes()?.contains { $0.folder == "/usr/lib" }
  }

  private static func volumes() -> [(folder: String, isReadOnly: Bool)]? {
    // Not `statfs`, because Apple wants a declared reason for it.
    let count = getfsstat(nil, 0, MNT_NOWAIT)
    guard count > 0 else { return nil }
    var volumes = Array<statfs>(repeating: statfs(), count: Int(count))
    let found = getfsstat(
      &volumes, Int32(volumes.count * MemoryLayout<statfs>.stride), MNT_NOWAIT)
    guard found > 0 else { return nil }
    return volumes.prefix(Int(found)).map { volume in
      let folder = withUnsafeBytes(of: volume.f_mntonname) {
        String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
      }
      return (folder, volume.f_flags & UInt32(MNT_RDONLY) != 0)
    }
  }

  /// Code that was changed or made in memory, or nil if that cannot be checked.
  var modifiedCode: () -> [String]? = {
    #if DEBUG
      // Flutter makes code in memory in debug builds.
      return CodeScanner.scan()?.filter { $0 != "generated" }
    #else
      return CodeScanner.scan()
    #endif
  }

  /// Functions that now lead to a jailbreak's library or to code made in memory.
  var changedFunctions: () -> [String] = FunctionScanner.scan

  /// Memory that is not as iOS leaves it, or nil if that cannot be checked.
  var memoryChanges: () -> [String]? = MemoryScanner.changes

  /// For checks that run one after the other, so that each slow scan runs once. Only for
  /// one thread.
  func sharingScans() -> ProcessProbe {
    var shared = self
    shared.modifiedCode = Recent(modifiedCode).get
    shared.changedFunctions = Recent(changedFunctions).get
    shared.hiddenLibraries = Recent(hiddenLibraries).get
    return shared
  }

  /// Whether the app can write where the sandbox forbids it.
  var canWriteOutsideSandbox: () -> Bool = {
    let path = "/private/app_security_handler_\(UUID().uuidString)"
    let file = open(path, O_CREAT | O_WRONLY, 0o600)
    guard file >= 0 else { return false }
    close(file)
    unlink(path)
    return true
  }

  var isLocalPortOpen: (UInt16) -> Bool = { port in
    let descriptor = socket(AF_INET, SOCK_STREAM, 0)
    guard descriptor >= 0 else { return false }
    defer { close(descriptor) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    // On this device a closed port answers at once, so this does not block.
    return withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
      }
    }
  }
}

#if targetEnvironment(simulator)
  let isSimulator = true
#else
  let isSimulator = false
#endif

/// Macs with an Apple chip can run iOS apps. They have files that no iPhone has.
let isMac = ProcessInfo.processInfo.isiOSAppOnMac

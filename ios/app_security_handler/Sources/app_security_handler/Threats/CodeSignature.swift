import Foundation
import MachO

/// Reads the signature inside the app's own program, as iOS loaded it.
///
/// Tools that install without a real certificate, such as TrollStore, put another
/// team in it, or none.
enum CodeSignature {
  /// The team of each part of the signature, empty for a part without one.
  ///
  /// Nil if there is no signature to read, as in the Simulator.
  static func teamIds() -> Set<String>? {
    if isSimulator { return nil }
    for index in 0..<_dyld_image_count() {
      guard let header = _dyld_get_image_header(index), header.pointee.filetype == MH_EXECUTE
      else { continue }
      return signature(of: header, slide: _dyld_get_image_vmaddr_slide(index))
        .flatMap(teamIds(in:))
    }
    return nil
  }

  private static func signature(of header: UnsafePointer<mach_header>, slide: Int)
    -> UnsafeRawBufferPointer?
  {
    var command = UnsafeRawPointer(header) + MemoryLayout<mach_header_64>.size
    var linkEdit: segment_command_64?
    var location: linkedit_data_command?
    for _ in 0..<header.pointee.ncmds {
      let info = command.loadUnaligned(as: load_command.self)
      if info.cmd == UInt32(LC_SEGMENT_64) {
        let segment = command.loadUnaligned(as: segment_command_64.self)
        // The name comes after the type and the size.
        let name = (command + MemoryLayout<load_command>.size).assumingMemoryBound(to: CChar.self)
        if strncmp(name, SEG_LINKEDIT, 16) == 0 { linkEdit = segment }
      } else if info.cmd == UInt32(LC_CODE_SIGNATURE) {
        location = command.loadUnaligned(as: linkedit_data_command.self)
      }
      command += Int(info.cmdsize)
    }
    guard let linkEdit, let location, UInt64(location.dataoff) >= linkEdit.fileoff,
      UInt64(location.dataoff) + UInt64(location.datasize) <= linkEdit.fileoff + linkEdit.vmsize
    else { return nil }
    let address = linkEdit.vmaddr + UInt64(location.dataoff) - linkEdit.fileoff
    return UnsafeRawBufferPointer(
      start: UnsafeRawPointer(bitPattern: UInt(address) &+ UInt(bitPattern: slide)),
      count: Int(location.datasize))
  }

  /// `signature` has a list of parts. The ones that matter are code directories.
  static func teamIds(in signature: UnsafeRawBufferPointer) -> Set<String>? {
    func number(_ offset: Int) -> Int? {
      guard offset >= 0, offset + 4 <= signature.count else { return nil }
      return Int(UInt32(bigEndian: signature.loadUnaligned(fromByteOffset: offset, as: UInt32.self)))
    }
    guard number(0) == 0xfade_0cc0, let count = number(8), count < 100 else { return nil }
    var teams: Set<String> = []
    for index in 0..<count {
      guard let part = number(16 + index * 8), number(part) == 0xfade_0c02,
        let version = number(part + 8)
      else { continue }
      // Older versions have no field for the team.
      let offset = version >= 0x20200 ? number(part + 48) ?? 0 : 0
      let start = part + offset
      guard offset != 0, start < signature.count else {
        teams.insert("")
        continue
      }
      teams.insert(String(decoding: signature[start...].prefix { $0 != 0 }.prefix(32), as: UTF8.self))
    }
    return teams.isEmpty ? nil : teams
  }
}

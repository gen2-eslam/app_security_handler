import Foundation

/// What iOS says about the last known location.
enum LocationOrigin: Equatable {
  case noPermission
  case noLocation
  case real
  case simulated
}

/// Reports a last known location that software made up, for example Xcode or a
/// tool on a computer.
final class LocationSpoofingDetector: ThreatDetector {
  let id = "locationSpoofing"

  private let readOrigin: () -> LocationOrigin

  init(readOrigin: @escaping () -> LocationOrigin = LocationSpoofingDetector.systemOrigin) {
    self.readOrigin = readOrigin
  }

  func check() -> DetectionResult {
    switch readOrigin() {
    case .noPermission: return .unknown("noPermission")
    case .noLocation: return .unknown("noLocation")
    case .real: return DetectionResult(findings: [])
    case .simulated: return DetectionResult(findings: ["simulated"])
    }
  }

  /// Asks Core Location by name, without linking it.
  ///
  /// The App Store wants a purpose text in the Info.plist of every app that links
  /// it, also from apps that do not use location.
  static func systemOrigin() -> LocationOrigin {
    DispatchQueue.main.sync {
      // An app that uses location has loaded it already.
      guard let type = NSClassFromString("CLLocationManager") as? NSObject.Type else {
        return .noPermission
      }
      let manager = type.init()
      // authorizedAlways and authorizedWhenInUse.
      guard let status = manager.value(forKey: "authorizationStatus") as? Int,
        status == 3 || status == 4
      else { return .noPermission }
      guard let location = manager.value(forKey: "location") as? NSObject,
        let source = location.value(forKey: "sourceInformation") as? NSObject,
        let isSimulated = source.value(forKey: "isSimulatedBySoftware") as? Bool
      else { return .noLocation }
      return isSimulated ? .simulated : .real
    }
  }
}

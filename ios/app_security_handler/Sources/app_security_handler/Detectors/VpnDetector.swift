import CFNetwork
import Foundation
import Network

/// Finds a VPN by the names of the network interfaces that have proxy settings.
///
/// `getifaddrs` is not used because it also lists the `utun` interfaces that
/// iOS opens for itself, which would report a VPN that is not there.
final class VpnDetector: ObservableThreatDetector {
  let id = "vpn"

  private static let tunnelPrefixes = ["utun", "tun", "tap", "ppp", "ipsec"]

  private var monitor: NWPathMonitor?
  private var lastReported: DetectionResult?

  func check() -> DetectionResult {
    Self.evaluate(CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any])
  }

  /// `__SCOPED__` is not documented by Apple. If it is missing, because the
  /// device is offline or iOS changed, the answer is `unknown`.
  static func evaluate(_ settings: [String: Any]?) -> DetectionResult {
    guard let scoped = settings?["__SCOPED__"] as? [String: Any] else {
      return DetectionResult(state: .unknown)
    }
    let tunnels = scoped.keys
      .filter { name in tunnelPrefixes.contains { name.hasPrefix($0) } }
      .sorted()
    return DetectionResult(state: tunnels.isEmpty ? .inactive : .active, details: tunnels)
  }

  func start(onResult: @escaping (DetectionResult) -> Void) {
    stop()
    // A cancelled NWPathMonitor cannot be restarted, so each start needs a new one.
    let newMonitor = NWPathMonitor()
    monitor = newMonitor

    let report = { [weak self, weak newMonitor] in
      guard let self, let newMonitor, self.monitor === newMonitor else { return }
      let result = self.check()
      guard result != self.lastReported else { return }
      self.lastReported = result
      onResult(result)
    }

    newMonitor.pathUpdateHandler = { _ in
      report()
      // The proxy settings can update slightly after the network path does.
      DispatchQueue.main.asyncAfter(deadline: .now() + 1, execute: report)
    }
    newMonitor.start(queue: .main)
  }

  func stop() {
    monitor?.cancel()
    monitor = nil
    lastReported = nil
  }
}

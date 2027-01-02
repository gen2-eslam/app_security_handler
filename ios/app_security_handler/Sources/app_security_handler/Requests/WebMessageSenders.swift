import WebKit

/// Where a web page comes from: scheme, host and port.
public struct WebOrigin: Hashable {
  let scheme: String
  let host: String
  let port: Int

  /// Write `host` as the web view does, so without a path and in the `xn--` form if it has
  /// other than ASCII letters. Without a port it is the usual one of the scheme.
  public init(scheme: String = "https", host: String, port: Int = 0) {
    self.scheme = scheme.lowercased()
    self.host = host.lowercased()
    // WebKit also writes 0 for the usual port.
    let usual = ["https": 443, "http": 80][self.scheme] ?? 0
    self.port = port == 0 ? usual : port
  }
}

/// Decides which web pages may send a message to your own `WKScriptMessageHandler`.
///
/// It looks at the frame that sent the message, not at the address of the web view: a frame
/// inside your page, such as an advertisement, can call the same handler. It says nothing
/// about what is in the message, and a script that was put into an allowed page is allowed.
public struct WebMessageSenders {
  private let origins: Set<WebOrigin>
  private let allowsFrames: Bool

  /// Each origin has to match exactly, so a subdomain needs its own. `allowsFrames` also
  /// allows frames inside a page, if their own origin is in `origins`.
  public init(_ origins: Set<WebOrigin>, allowsFrames: Bool = false) {
    self.origins = origins
    self.allowsFrames = allowsFrames
  }

  /// Empty if the sender is allowed.
  @MainActor
  public func rejectionReasons(for message: WKScriptMessage) -> Set<RejectionReason> {
    let origin = message.frameInfo.securityOrigin
    return rejectionReasons(
      scheme: origin.protocol, host: origin.host, port: origin.port,
      isMainFrame: message.frameInfo.isMainFrame)
  }

  /// The same for the plain values of a `WKFrameInfo`.
  public func rejectionReasons(scheme: String, host: String, port: Int, isMainFrame: Bool)
    -> Set<RejectionReason>
  {
    // Pages without an origin of their own all look the same: `file:` and `data:` pages, and
    // frames with the `sandbox` attribute.
    guard !scheme.isEmpty, !host.isEmpty, isMainFrame || allowsFrames,
      origins.contains(WebOrigin(scheme: scheme, host: host, port: port))
    else { return [.origin] }
    return []
  }
}

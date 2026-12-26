import ObjectiveC
import UIKit

/// Keeps the keyboards of other apps out of this app, which could read what the user
/// types.
///
/// iOS asks the app's delegate, and Flutter does not pass that question to plugins. So
/// this adds the answer to the delegate. An answer that the app has itself still counts.
@MainActor
enum KeyboardBlocker {
  private typealias Answer =
    @convention(c) (AnyObject, Selector, UIApplication, UIApplication.ExtensionPointIdentifier)
    -> Bool

  private static let question = #selector(
    UIApplicationDelegate.application(_:shouldAllowExtensionPointIdentifier:))

  private static var isBlocking = false
  private static var prepared: [ObjectIdentifier] = []

  /// Returns whether they are blocked now.
  static func setEnabled(_ enabled: Bool, application: UIApplication = .shared) -> Bool {
    guard let delegate = application.delegate, prepare(delegate) else { return false }
    isBlocking = enabled
    // iOS remembers which questions a delegate answers, and reads that again now.
    application.delegate = delegate
    if enabled {
      // iOS only asks when a keyboard opens, so close one that is open already.
      application.sendAction(
        #selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
    return enabled
  }

  /// Returns false if the delegate cannot be changed.
  static func prepare(_ delegate: UIApplicationDelegate) -> Bool {
    guard let type = object_getClass(delegate) else { return false }
    guard !prepared.contains(ObjectIdentifier(type)) else { return true }
    // Of the class itself or of one above it.
    let original = class_getInstanceMethod(type, question).map {
      unsafeBitCast(method_getImplementation($0), to: Answer.self)
    }
    let answer:
      @convention(block) (AnyObject, UIApplication, UIApplication.ExtensionPointIdentifier) -> Bool =
        { delegate, application, point in
          MainActor.assumeIsolated {
            if isBlocking, point == .keyboard { return false }
            return original?(delegate, question, application, point) ?? true
          }
        }
    let implementation = imp_implementationWithBlock(answer)
    // BOOL is `bool` on every 64-bit device: B. The Simulator on Intel does not mind.
    if !class_addMethod(type, question, implementation, "B@:@@") {
      guard let own = class_getInstanceMethod(type, question) else { return false }
      method_setImplementation(own, implementation)
    }
    prepared.append(ObjectIdentifier(type))
    return true
  }
}

import 'package:flutter/foundation.dart';

/// What came from outside the app, for [RequestDecision].
enum RequestKind {
  /// A link that opened the app, checked with a `DeepLinkPolicy`.
  deepLink,

  /// A page that a web view wants to open, checked with a `WebViewPolicy`.
  webNavigation,

  /// A message from JavaScript, checked with a `WebViewPolicy`.
  webMessage,

  /// An intent or a broadcast, checked in the app's native code. Android only.
  externalRequest,

  /// Another app that called the app's own service or provider, checked in the app's
  /// native code. Android only.
  caller,
}

/// Why a request was rejected. It names the rule and never the value.
enum RejectionReason {
  /// It cannot be read, or can be read in more than one way.
  malformed,
  tooLong,
  scheme,

  /// It has a user name or password, which can hide the real host.
  userInfo,
  host,
  port,
  path,
  fragment,
  unknownParameter,
  duplicateParameter,
  missingParameter,
  invalidParameter,
  action,
  category,
  component,
  mimeType,
  unknownExtra,
  invalidExtra,

  /// It asks for, or gives, access to files of an app.
  uriPermission,

  /// Who sent it is known, and not allowed.
  caller,

  /// Android does not say who sent it.
  callerUnknown,

  /// The web page that sent it is not allowed.
  origin,

  /// The message does not have the expected form.
  message,

  /// A reason that this version does not know.
  other,
}

/// Whether the app should go on with a request from outside.
///
/// A rejected one is no proof of an attack: old links and mistakes cause it too. An
/// allowed one only has the expected form. Ask for a login, a confirmation and your
/// server as if the user had opened the screen by hand.
@immutable
class RequestDecision {
  const RequestDecision.allowed(this.kind) : reasons = const {};

  RequestDecision.rejected(this.kind, Set<RejectionReason> reasons)
    : assert(reasons.isNotEmpty),
      reasons = Set.unmodifiable(reasons);

  /// Reads a rejection of the native side. A name that this version does not know
  /// becomes [RejectionReason.other], so it stays a rejection.
  @internal
  factory RequestDecision.fromMap(Map<Object?, Object?>? map) {
    final reasons = map?['reasons'];
    return RequestDecision.rejected(
      RequestKind.values.asNameMap()[map?['kind']] ??
          RequestKind.externalRequest,
      {
        for (final reason in reasons is List ? reasons : const [])
          RejectionReason.values.asNameMap()[reason] ?? RejectionReason.other,
        if (reasons is! List || reasons.isEmpty) RejectionReason.other,
      },
    );
  }

  final RequestKind kind;

  /// Every rule that it breaks. Empty if it is allowed.
  final Set<RejectionReason> reasons;

  bool get isAllowed => reasons.isEmpty;

  @override
  bool operator ==(Object other) =>
      other is RequestDecision &&
      other.kind == kind &&
      setEquals(other.reasons, reasons);

  @override
  int get hashCode => Object.hash(kind, Object.hashAllUnordered(reasons));

  /// Has no address, text or name from the request, so that it can be logged.
  @override
  String toString() =>
      'RequestDecision(${kind.name}: '
      '${isAllowed ? 'allowed' : reasons.map((r) => r.name).join(', ')})';
}

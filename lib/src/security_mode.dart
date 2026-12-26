import 'package:flutter/foundation.dart';

/// Who a build of your app is for.
///
/// The checks run and report the same in both, so testers see what your users
/// would get. Only what stands in the way of a test is different.
enum SecurityMode {
  /// For your users: everything works as you set it.
  production,

  /// For developers and testers: `SecurityGate` never locks, and the methods that
  /// block or cover something leave it open and return false. So testers can use
  /// an emulator and send you screenshots.
  ///
  /// Never give such a build to your users.
  testing;

  /// The mode of this build:
  ///
  /// * what you pass to `flutter build` or `flutter run`, for example
  ///   `--dart-define=SECURITY_MODE=testing`;
  /// * without that, [testing] in a debug build and [production] in every other.
  ///
  /// It is fixed when the app is built, so nobody can switch it in the app. Text
  /// that is not a mode means [production].
  static const SecurityMode fromBuild = _name == 'testing'
      ? testing
      : _name == '' && kDebugMode
      ? testing
      : production;

  static const _name = String.fromEnvironment('SECURITY_MODE');
}

/// Whether developer mode is turned on.
enum DevModeStatus {
  /// Developer options are on. This is the risky state.
  enabled,

  /// Developer options are off.
  disabled,

  /// The check could not run, so nothing is known. Do not treat it as
  /// [disabled]. This is always the answer on iOS.
  unknown;

  /// Reads the map sent by the native side. Anything unexpected becomes
  /// [unknown].
  factory DevModeStatus.fromMap(Map<Object?, Object?>? map) =>
      switch (map?['state']) {
        'active' => enabled,
        'inactive' => disabled,
        _ => unknown,
      };
}

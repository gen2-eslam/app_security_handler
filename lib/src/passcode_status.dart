/// Whether the device is protected by a screen lock.
enum PasscodeStatus {
  /// The device has a passcode, PIN, pattern or password.
  enabled,

  /// The device has no secure screen lock, so anyone holding it can open it.
  /// This is the risky state.
  notSet,

  /// The check could not run, so nothing is known. Do not treat it as
  /// [enabled] or [notSet].
  unknown;

  /// Reads the map sent by the native side, where `active` means that a
  /// passcode is set. Anything unexpected becomes [unknown].
  factory PasscodeStatus.fromMap(Map<Object?, Object?>? map) =>
      switch (map?['state']) {
        'active' => enabled,
        'inactive' => notSet,
        _ => unknown,
      };
}

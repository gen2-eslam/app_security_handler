/// Whether the app is being recorded.
enum ScreenRecordingStatus {
  /// The screen is being captured now. On iOS this also covers mirroring, such
  /// as AirPlay.
  recording,

  /// The screen is not being captured.
  notRecording,

  /// This device cannot report screen recording, because it runs a version
  /// older than Android 15. No other status follows.
  unsupported,
}

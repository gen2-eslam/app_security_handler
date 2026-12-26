/// What `onOngoingCall` reports.
enum CallState {
  /// A call started while you were listening.
  started,

  /// A call was already running when you started to listen.
  ongoing,

  /// The call ended.
  stopped,
}

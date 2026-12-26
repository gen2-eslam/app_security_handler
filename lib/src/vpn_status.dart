import 'package:flutter/foundation.dart';

/// Whether a VPN is running on the device.
enum VpnState {
  /// A VPN was found.
  active,

  /// The check ran and found no VPN.
  inactive,

  /// The check could not run, so nothing is known. Do not treat it as
  /// [inactive].
  unknown,
}

/// The result of a VPN check.
@immutable
class VpnStatus {
  const VpnStatus(this.state, {this.interfaces = const []});

  /// Reads the map sent by the native side. Anything unexpected becomes
  /// [VpnState.unknown].
  factory VpnStatus.fromMap(Map<Object?, Object?>? map) {
    final interfaces = map?['details'];
    return VpnStatus(
      VpnState.values.asNameMap()[map?['state']] ?? VpnState.unknown,
      interfaces: interfaces is List
          ? List.unmodifiable(interfaces.whereType<String>())
          : const [],
    );
  }

  final VpnState state;

  /// The network interfaces that matched, such as `utun4` or `tun0`.
  ///
  /// The name gives the type of tunnel, not the app that opened it. Log it to
  /// tell real VPNs from false positives.
  final List<String> interfaces;

  @override
  bool operator ==(Object other) =>
      other is VpnStatus &&
      other.state == state &&
      listEquals(other.interfaces, interfaces);

  @override
  int get hashCode => Object.hash(state, Object.hashAll(interfaces));

  @override
  String toString() => 'VpnStatus(${state.name}, interfaces: $interfaces)';
}

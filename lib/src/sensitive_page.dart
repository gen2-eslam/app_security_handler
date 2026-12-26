import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

import 'app_security_handler.dart';
import 'screen_protection.dart';
import 'security_mode.dart';

/// Protects the screen while [child] is open, for example a page with passwords,
/// cards or private data.
///
/// ```dart
/// MaterialPageRoute<void>(
///   builder: (context) => const SensitivePage(child: PaymentPage()),
/// )
/// ```
///
/// Pages can open each other: a protection stays on until the last page that wants
/// it closes, and longer if you turned it on yourself with a method such as
/// `setScreenshotBlocking`.
///
/// It is on for the whole app as long as this widget is in the tree. That is also
/// so while another page is on top of it, or for a tab that is kept alive but not
/// shown.
///
/// In [SecurityMode.testing] nothing is turned on.
class SensitivePage extends StatefulWidget {
  const SensitivePage({
    required this.child,
    this.protections = ScreenProtection.standard,
    @visibleForTesting this.security,
    super.key,
  });

  final Widget child;

  /// What to turn on. By default [ScreenProtection.standard], where
  /// [ScreenProtection.screenControl] keeps blind users out before Android 14.
  final Set<ScreenProtection> protections;

  final AppSecurityHandler? security;

  @override
  State<SensitivePage> createState() => _SensitivePageState();
}

class _SensitivePageState extends State<SensitivePage> {
  late final _security = widget.security ?? AppSecurityHandler.instance;

  @override
  void initState() {
    super.initState();
    _security.holdProtections(this, widget.protections);
  }

  @override
  void didUpdateWidget(SensitivePage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!setEquals(widget.protections, oldWidget.protections)) {
      _security.holdProtections(this, widget.protections);
    }
  }

  @override
  void dispose() {
    _security.holdProtections(this, const {});
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

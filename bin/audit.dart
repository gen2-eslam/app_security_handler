import 'dart:io';

import 'package:app_security_handler/src/audit/audit.dart';

/// Checks the app that uses this package. Run it in the folder of the app:
///
///   dart run app_security_handler:audit
Future<void> main(List<String> arguments) async {
  exitCode = runAudit(arguments, out: stdout, err: stderr);
}

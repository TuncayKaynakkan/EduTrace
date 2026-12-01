import 'dart:io';

import 'package:flutter/foundation.dart';

/// Opens web links in the default browser, and only safe ones.
///
/// A link may come from outside (the GitHub release answer), so it is checked first,
/// and it never passes through `cmd`, where `&`, `|` or `^` would start another command.
class UrlLauncher {
  static const Set<String> _allowedHosts = {
    'github.com',
    'buy.polar.sh',
    'aistudio.google.com',
  };

  // Plain URL characters only: no spaces, quotes, `&`, `|`, `^`, `<`, `>`, `%` or control chars
  static final RegExp _safeChars = RegExp(r"^[A-Za-z0-9\-._~:/?#=+@]+$");

  /// Whether [url] is an https link to a host the panel is allowed to open.
  static bool isSafe(String url) {
    if (url.length > 512 || !_safeChars.hasMatch(url)) {
      return false;
    }
    final uri = Uri.tryParse(url);
    if (uri == null || uri.scheme != 'https' || uri.userInfo.isNotEmpty || uri.hasPort) {
      return false;
    }
    return _allowedHosts.contains(uri.host);
  }

  /// Opens [url] when it is safe; returns whether it was started.
  static Future<bool> open(String url) async {
    if (!Platform.isWindows || !isSafe(url)) {
      debugPrint('UrlLauncher: link refused');
      return false;
    }
    try {
      await Process.run('rundll32', ['url.dll,FileProtocolHandler', url]);
      return true;
    } catch (e) {
      debugPrint('Browser open error: $e');
      return false;
    }
  }
}

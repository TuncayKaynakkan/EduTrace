import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import 'url_launcher.dart';

/// Version of this build. Keep in step with pubspec.yaml and installer/edutrace.iss
/// (test/update_service_test.dart fails when they drift apart).
const String appVersion = '1.3.1';

/// A release newer than the running build.
class UpdateInfo {
  const UpdateInfo({required this.version, required this.url});

  /// Version without the leading "v", e.g. "1.3.0".
  final String version;

  /// Release page on GitHub.
  final String url;
}

/// Tells the user when a newer release exists.
///
/// One request to GitHub's public release API per start, no identifiers sent, and
/// nothing is downloaded or installed: the user opens the release page themselves.
/// Creating the file `%APPDATA%\EduTrace\guncelleme-kontrolu-kapali` turns it off.
class UpdateService extends ChangeNotifier {
  static const String releaseApi =
      'https://api.github.com/repos/TuncayKaynakkan/EduTrace/releases/latest';
  static const String releaseUrlPrefix = 'https://github.com/TuncayKaynakkan/EduTrace/';

  UpdateInfo? _available;
  bool _dismissed = false;

  /// The newer release, once one was found.
  UpdateInfo? get available => _available;

  /// Whether the banner should show.
  bool get visible => _available != null && !_dismissed;

  /// Hides the banner until the next start.
  void dismiss() {
    _dismissed = true;
    notifyListeners();
  }

  /// Whether `latest` is a higher x.y.z than `current`; anything unparsable is "not newer".
  static bool isNewer(String latest, String current) {
    final a = _parts(latest);
    final b = _parts(current);
    if (a == null || b == null) {
      return false;
    }
    for (var i = 0; i < 3; i++) {
      if (a[i] != b[i]) {
        return a[i] > b[i];
      }
    }
    return false;
  }

  static List<int>? _parts(String version) {
    final match = RegExp(r'^v?(\d+)\.(\d+)\.(\d+)').firstMatch(version.trim());
    if (match == null) {
      return null;
    }
    return [for (var i = 1; i <= 3; i++) int.parse(match.group(i)!)];
  }

  /// The update described by a GitHub "latest release" answer, or null.
  ///
  /// The link must stay on this project's GitHub pages: the banner opens it.
  static UpdateInfo? parse(String body, String current) {
    try {
      final data = jsonDecode(body);
      if (data is! Map) {
        return null;
      }
      final tag = data['tag_name'];
      final url = data['html_url'];
      if (tag is! String || url is! String || !url.startsWith(releaseUrlPrefix) || !UrlLauncher.isSafe(url)) {
        return null;
      }
      if (!isNewer(tag, current)) {
        return null;
      }
      return UpdateInfo(version: tag.replaceFirst(RegExp(r'^v'), ''), url: url);
    } catch (_) {
      return null;
    }
  }

  static bool get _disabled {
    final appData = Platform.environment['APPDATA'];
    if (appData == null) {
      return false;
    }
    return File('$appData\\EduTrace\\guncelleme-kontrolu-kapali').existsSync();
  }

  /// Asks GitHub once; every failure (offline, rate limit, odd answer) is silent.
  Future<void> kontrolEt() async {
    if (_disabled) {
      return;
    }
    try {
      final response = await http
          .get(
            Uri.parse(releaseApi),
            headers: {'Accept': 'application/vnd.github+json', 'User-Agent': 'EduTrace/$appVersion'},
          )
          .timeout(const Duration(seconds: 10));
      if (response.statusCode != 200) {
        return;
      }
      _available = parse(response.body, appVersion);
      if (_available != null) {
        notifyListeners();
      }
    } catch (e) {
      debugPrint('Update check skipped: $e');
    }
  }
}

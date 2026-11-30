import 'package:flutter/material.dart';
import 'package:edutrace/main.dart';
import 'package:edutrace/services/language_service.dart';
import 'package:edutrace/services/license_service.dart';
import 'package:edutrace/services/socket_service.dart';
import 'package:edutrace/services/update_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

/// A socket service that never touches the network or starts the engine.
class _OfflineSocketService extends SocketService {
  @override
  Future<void> connect() async {}
}

/// An update service that never asks GitHub.
class _OfflineUpdateService extends UpdateService {
  @override
  Future<void> kontrolEt() async {}
}

void main() {
  testWidgets('Dashboard renders its stat cards and panels', (tester) async {
    // The dashboard is a wide desktop layout; the default test surface is too small.
    tester.view.physicalSize = const Size(2400, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    late LanguageService lang;

    await tester.pumpWidget(
      MultiProvider(
        providers: [
          ChangeNotifierProvider<SocketService>(create: (_) => _OfflineSocketService()),
          ChangeNotifierProvider<LicenseService>(create: (_) => LicenseService()),
          ChangeNotifierProvider<LanguageService>(create: (_) => lang = LanguageService()),
          ChangeNotifierProvider<UpdateService>(create: (_) => _OfflineUpdateService()),
        ],
        child: const EduTraceApp(),
      ),
    );
    // Runs the dashboard's post-frame setup (listeners, language dialog on first launch).
    await tester.pump();

    // Texts come from the language service, so the test passes in Turkish and English.
    for (final key in [
      'stat_hosts',
      'stat_packets',
      'stat_apps',
      'stat_threats',
      'radar_title',
    ]) {
      expect(find.text(lang.text(key)), findsWidgets, reason: 'missing "$key"');
    }
    // The process panel title comes from the dictionary too.
    expect(
      find.text(lang.text('process_title')),
      findsWidgets,
    );
  });
}

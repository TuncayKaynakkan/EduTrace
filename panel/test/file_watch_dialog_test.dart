import 'package:edutrace/services/language_service.dart';
import 'package:edutrace/services/socket_service.dart';
import 'package:edutrace/widgets/file_watch_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

/// A socket service that never touches the network or starts the engine.
class _OfflineSocketService extends SocketService {
  @override
  Future<void> connect() async {}
}

Future<_OfflineSocketService> _open(WidgetTester tester) async {
  final socket = _OfflineSocketService();
  await tester.pumpWidget(
    MultiProvider(
      providers: [
        ChangeNotifierProvider<SocketService>.value(value: socket),
        ChangeNotifierProvider<LanguageService>(create: (_) => LanguageService()),
      ],
      child: MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: Center(
              child: ElevatedButton(
                onPressed: () => FileWatchDialog.show(context),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('open'));
  await tester.pumpAndSettle();
  return socket;
}

Map<String, dynamic> _alert({String name = 'a.exe', String sha = 'aa', String source = 'disk'}) => {
      'ad': name,
      'yol': 'C:\\Users\\x\\$name',
      'sha256': sha,
      'tespit': 'Known malware',
      'kaynak': source,
      'zaman': 1.0,
    };

void main() {
  testWidgets('The watcher starts as an explanation with an opt-in button and no switch', (tester) async {
    await _open(tester);

    expect(find.byType(FilledButton), findsOneWidget);
    expect(find.byType(Switch), findsNothing);
    expect(tester.widget<FilledButton>(find.byType(FilledButton)).onPressed, isNotNull);
  });

  testWidgets('The opt-in button is disabled where the watcher is not supported', (tester) async {
    final socket = await _open(tester);
    socket.applyFileWatch({'acik': false, 'destekleniyor': false});
    await tester.pumpAndSettle();

    expect(tester.widget<FilledButton>(find.byType(FilledButton)).onPressed, isNull);
  });

  testWidgets('When on it shows the counts, the warnings and the quarantine', (tester) async {
    final socket = await _open(tester);
    socket.applyFileWatch({
      'acik': true,
      'calisiyor': true,
      'destekleniyor': true,
      'taranan': 42,
      'hash_sayisi': 7,
      'uyarilar': [_alert(name: 'bad.exe', sha: 'aa', source: 'surucu'), _alert(name: 'old.exe', sha: 'bb')],
      'karantina': [
        {'kimlik': 'k1', 'ad': 'old.exe', 'yol': 'C:\\x\\old.exe', 'sha256': 'bb', 'tespit': 'x', 'zaman': 2.0},
      ],
    });
    await tester.pumpAndSettle();

    expect(tester.widget<Switch>(find.byType(Switch)).value, isTrue);
    expect(find.textContaining('42'), findsOneWidget);
    expect(find.text('bad.exe'), findsOneWidget, reason: 'an open warning');
    // old.exe is already quarantined, so it is listed once (in the quarantine), not as a warning
    expect(find.text('old.exe'), findsOneWidget);
    expect(find.byType(OutlinedButton), findsOneWidget, reason: 'one Quarantine button, for bad.exe');
    expect(find.byType(TextButton), findsNWidgets(2), reason: 'Restore and Close');
  });

  testWidgets('Empty lists and malformed data do not throw', (tester) async {
    final socket = await _open(tester);
    socket.applyFileWatch({'acik': true, 'uyarilar': 'x', 'karantina': null, 'taranan': 'many'});
    await tester.pumpAndSettle();

    expect(find.byType(Switch), findsOneWidget);
    expect(socket.fileAlerts, isEmpty);
    expect(socket.quarantined, isEmpty);
    expect(socket.fileWatchScanned, 0);
  });

  testWidgets('The Pro section is a hint on the free edition and lists results on Pro', (tester) async {
    final socket = await _open(tester);
    socket.applyFileWatch({'acik': true, 'destekleniyor': true, 'gelismis': false});
    await tester.pumpAndSettle();
    expect(socket.fileWatchAdvanced, isFalse);
    expect(find.textContaining('Pro'), findsOneWidget);
    expect(find.text('Trojan:Test'), findsNothing);

    socket.applyFileWatch({
      'acik': true,
      'destekleniyor': true,
      'gelismis': true,
      'defender': [
        {'tehdit': 'Trojan:Test', 'yol': 'C:\\x\\a.exe', 'siddet': 'Severe', 'islem_yapildi': true, 'zaman': 'z'},
      ],
      'surecler': [
        {'ad': 'a.exe', 'pid': 9, 'yol': 'C:\\x\\a.exe', 'neden': 'ayni_yol', 'uzak_adresler': ['203.0.113.9']},
      ],
    });
    await tester.pumpAndSettle();

    expect(find.text('Trojan:Test'), findsOneWidget);
    expect(find.textContaining('203.0.113.9'), findsOneWidget);
    expect(socket.defenderDetections, hasLength(1));
    expect(socket.processMatches, hasLength(1));
  });

  testWidgets('Malformed Pro data does not throw', (tester) async {
    final socket = await _open(tester);
    socket.applyFileWatch({
      'acik': true,
      'gelismis': true,
      'defender': 'x',
      'surecler': [
        {'ad': 'a.exe', 'uzak_adresler': 'not a list'},
      ],
    });
    await tester.pumpAndSettle();

    expect(socket.defenderDetections, isEmpty);
    expect(find.byType(Switch), findsOneWidget);
  });
}

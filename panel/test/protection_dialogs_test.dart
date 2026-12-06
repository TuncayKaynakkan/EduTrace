import 'package:edutrace/services/language_service.dart';
import 'package:edutrace/services/socket_service.dart';
import 'package:edutrace/widgets/incident_list.dart';
import 'package:edutrace/widgets/protection_settings_dialog.dart';
import 'package:edutrace/widgets/weekly_summary_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

/// A socket service that never touches the network or starts the engine.
class _OfflineSocketService extends SocketService {
  @override
  Future<void> connect() async {}
}

/// [settle] is false for a dialog that starts on a spinner, which never lets pumpAndSettle finish.
Future<_OfflineSocketService> _open(
  WidgetTester tester,
  void Function(BuildContext) show, {
  bool settle = true,
}) async {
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
              child: ElevatedButton(onPressed: () => show(context), child: const Text('open')),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('open'));
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
  }
  return socket;
}

void main() {
  testWidgets('The whitelist dialog lists what the engine sent', (tester) async {
    final socket = await _open(tester, ProtectionSettingsDialog.show);
    socket.applyWhitelist([
      {'girdi': '198.51.100.7', 'zaman': 1.0, 'not': 'NAS'},
      {'girdi': '192.168.1.0/24', 'zaman': 2.0, 'not': ''},
    ]);
    await tester.pumpAndSettle();

    expect(find.text('198.51.100.7'), findsOneWidget);
    expect(find.text('NAS'), findsOneWidget);
    expect(find.text('192.168.1.0/24'), findsOneWidget);
    // One remove button per entry
    expect(find.byIcon(Icons.close), findsNWidgets(2));
  });

  testWidgets('The notification switch follows the engine setting', (tester) async {
    final socket = await _open(tester, ProtectionSettingsDialog.show);
    expect(tester.widget<Switch>(find.byType(Switch)).value, isTrue, reason: 'on by default');

    socket.applyToastSetting({'acik': false, 'destekleniyor': true});
    await tester.pumpAndSettle();
    expect(tester.widget<Switch>(find.byType(Switch)).value, isFalse);

    socket.applyToastSetting({'acik': true, 'destekleniyor': false});
    await tester.pumpAndSettle();
    expect(tester.widget<Switch>(find.byType(Switch)).onChanged, isNull, reason: 'not on Windows');
  });

  testWidgets('The weekly summary shows the counts and the top source', (tester) async {
    final socket = await _open(tester, WeeklySummaryDialog.show, settle: false);
    expect(find.byType(CircularProgressIndicator), findsOneWidget);

    socket.applyWeeklySummary({
      'toplam': 14,
      'engellenen': 11,
      'adres_sayisi': 3,
      'onceki_toplam': 10,
      'turler': [
        {'tur': 'SYN Flood', 'adet': 9},
      ],
      'adresler': [
        {'ip': '198.51.100.7', 'adet': 9, 'engellendi': true},
      ],
      'gunluk': [
        for (var i = 0; i < 7; i++) {'tarih': '2026-12-0${i + 1}', 'adet': i == 6 ? 14 : 0},
      ],
      'metin': 'özet',
    });
    await tester.pumpAndSettle();

    expect(find.text('14'), findsNWidgets(2), reason: 'the total and the busiest day');
    expect(find.text('11'), findsOneWidget);
    expect(find.text('198.51.100.7'), findsOneWidget);
    expect(find.text('SYN Flood'), findsOneWidget);
  });

  testWidgets('An empty week and malformed data do not throw', (tester) async {
    final socket = await _open(tester, WeeklySummaryDialog.show, settle: false);
    socket.applyWeeklySummary({'toplam': 0, 'gunluk': 'x', 'turler': null});
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);

    socket.applyWeeklySummary({'toplam': 2, 'gunluk': [1, null], 'turler': 'x', 'adresler': [5]});
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  testWidgets('Whitelisting an incident asks first', (tester) async {
    final incident = {
      'id': '198.51.100.1@1',
      'ip': '198.51.100.1',
      'baslangic': 1795900000.0,
      'bitis': 1795900060.0,
      'adet': 1,
      'turler': [
        {'tur': 'SYN Flood', 'adet': 1},
      ],
      'engellendi': true,
      'zaman_cizelgesi': <Map<String, dynamic>>[],
      'cizelge_kesildi': false,
    };
    await _open(
      tester,
      (context) => showDialog<void>(
        context: context,
        builder: (_) => Dialog(
          child: SizedBox(
            width: 600,
            height: 400,
            child: IncidentList(incidents: [incident], english: true),
          ),
        ),
      ),
    );
    await tester.tap(find.textContaining('198.51.100.1'));
    await tester.pumpAndSettle();

    await tester.tap(find.byIcon(Icons.verified_user_outlined));
    await tester.pumpAndSettle();
    expect(find.byType(FilledButton), findsOneWidget, reason: 'the confirmation dialog');

    // The first action is the cancel button, whatever the language
    await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.byType(TextButton)).first);
    await tester.pumpAndSettle();
    expect(find.byType(FilledButton), findsNothing);
  });
}

import 'package:edutrace/services/language_service.dart';
import 'package:edutrace/services/socket_service.dart';
import 'package:edutrace/widgets/history_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

/// A socket service that never touches the network or starts the engine.
class _OfflineSocketService extends SocketService {
  @override
  Future<void> connect() async {}
}

Map<String, dynamic> _alert(double time, String type, String action, {bool blocked = true}) => {
      'zaman': time,
      'ip': '198.51.100.1',
      'saldiri_turu': type,
      'kaynak': 'imza',
      'aciklama': '',
      'islem': action,
      'engellendi': blocked,
    };

Future<_OfflineSocketService> _openDialog(WidgetTester tester) async {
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
                onPressed: () => HistoryDialog.show(context),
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

void main() {
  const first = 1795900000.0;
  final alerts = [
    _alert(first + 60, 'SYN Flood', 'action-two'),
    _alert(first, 'SYN Flood', 'action-one'),
  ];
  final incident = {
    'id': '198.51.100.1@1795900000',
    'ip': '198.51.100.1',
    'baslangic': first,
    'bitis': first + 60,
    'adet': 2,
    'turler': [
      {'tur': 'SYN Flood', 'adet': 2},
    ],
    'kaynaklar': ['imza'],
    'engellendi': true,
    'son_islem': 'action-two',
    'zaman_cizelgesi': alerts.reversed.toList(),
    'cizelge_kesildi': false,
  };

  testWidgets('History groups alerts into one incident and expands to its timeline',
      (tester) async {
    final socket = await _openDialog(tester);
    socket.applyHistory({
      'gun': 1,
      'pro': false,
      'olaylar': alerts,
      'olay_gruplari': [incident],
    });
    await tester.pumpAndSettle();

    // Two alerts, one row
    expect(find.textContaining('198.51.100.1'), findsOneWidget);
    // The timeline stays hidden until the incident is opened
    expect(find.text('action-one'), findsNothing);

    await tester.tap(find.textContaining('198.51.100.1'));
    await tester.pumpAndSettle();
    expect(find.text('action-one'), findsOneWidget);
    expect(find.text('action-two'), findsOneWidget);
  });

  testWidgets('The toggle switches to the flat list of every alert', (tester) async {
    final socket = await _openDialog(tester);
    socket.applyHistory({
      'gun': 1,
      'olaylar': alerts,
      'olay_gruplari': [incident],
    });
    await tester.pumpAndSettle();
    expect(find.text('action-two'), findsNothing);

    await tester.tap(find.byIcon(Icons.list));
    await tester.pumpAndSettle();
    expect(find.text('action-one'), findsOneWidget);
    expect(find.text('action-two'), findsOneWidget);
  });

  testWidgets('An older engine without incident groups still shows the flat list',
      (tester) async {
    final socket = await _openDialog(tester);
    socket.applyHistory({'gun': 1, 'olaylar': alerts});
    await tester.pumpAndSettle();

    expect(socket.incidentsAvailable, isFalse);
    expect(find.byIcon(Icons.list), findsNothing, reason: 'no toggle without groups');
    expect(find.text('action-one'), findsOneWidget);
  });

  test('Malformed history messages do not throw', () {
    final socket = _OfflineSocketService();
    socket.applyHistory({'olaylar': 'x', 'olay_gruplari': 'y'});
    expect(socket.history, isEmpty);
    expect(socket.incidents, isEmpty);
    socket.applyHistory({
      'olay_gruplari': [1, 'a', null, {'ip': '198.51.100.9'}],
    });
    expect(socket.incidents, hasLength(1));
  });
}

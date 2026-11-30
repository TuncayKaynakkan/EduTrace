import 'dart:io';

import 'package:edutrace/services/update_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('appVersion matches pubspec.yaml and the installer', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    final pub = RegExp(r'^version:\s*(\d+\.\d+\.\d+)', multiLine: true).firstMatch(pubspec)!.group(1);
    expect(appVersion, pub);
    final iss = File('../installer/edutrace.iss').readAsStringSync();
    final inno = RegExp(r'#define AppVersion "(\d+\.\d+\.\d+)"').firstMatch(iss)!.group(1);
    expect(appVersion, inno);
  });

  test('isNewer compares x.y.z numerically', () {
    expect(UpdateService.isNewer('v1.3.0', '1.2.0'), isTrue);
    expect(UpdateService.isNewer('1.10.0', '1.9.9'), isTrue);
    expect(UpdateService.isNewer('v1.2.0', '1.2.0'), isFalse);
    expect(UpdateService.isNewer('v1.1.9', '1.2.0'), isFalse);
    expect(UpdateService.isNewer('beta', '1.2.0'), isFalse);
    expect(UpdateService.isNewer('v2.0.0', 'bozuk'), isFalse);
  });

  test('parse returns the update only for a newer release on this project', () {
    const iyi = '{"tag_name":"v1.3.0","html_url":"https://github.com/TuncayKaynakkan/EduTrace/releases/tag/v1.3.0"}';
    final info = UpdateService.parse(iyi, '1.2.0');
    expect(info?.version, '1.3.0');
    expect(info?.url, startsWith(UpdateService.releaseUrlPrefix));

    expect(UpdateService.parse(iyi, '1.3.0'), isNull);
    expect(
      UpdateService.parse('{"tag_name":"v9.0.0","html_url":"https://ornek.example/indir"}', '1.2.0'),
      isNull,
      reason: 'a link outside the project must never be offered',
    );
    expect(UpdateService.parse('{"tag_name":"v9.0.0"}', '1.2.0'), isNull);
    expect(UpdateService.parse('json degil', '1.2.0'), isNull);
    expect(UpdateService.parse('[1,2]', '1.2.0'), isNull);
  });
}

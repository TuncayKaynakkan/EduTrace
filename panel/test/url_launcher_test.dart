import 'package:flutter_test/flutter_test.dart';
import 'package:edutrace/services/url_launcher.dart';
import 'package:edutrace/services/update_service.dart';

void main() {
  test('allows the project and store links', () {
    expect(UrlLauncher.isSafe('https://github.com/TuncayKaynakkan/EduTrace/releases/tag/v1.3.1'), isTrue);
    expect(UrlLauncher.isSafe('https://aistudio.google.com/app/apikey'), isTrue);
  });

  test('refuses cmd metacharacters and other hosts', () {
    for (final bad in [
      'https://github.com/TuncayKaynakkan/EduTrace/x&calc.exe',
      'https://github.com/TuncayKaynakkan/EduTrace/x|calc',
      'https://github.com/TuncayKaynakkan/EduTrace/x^y',
      'https://github.com/TuncayKaynakkan/EduTrace/x y',
      'https://github.com/TuncayKaynakkan/EduTrace/x%0acalc',
      'http://github.com/TuncayKaynakkan/EduTrace/',
      'https://evil.example/https://github.com/',
      'https://github.com@evil.example/',
      'https://github.com:444/x',
      'file:///C:/Windows/System32/calc.exe',
    ]) {
      expect(UrlLauncher.isSafe(bad), isFalse, reason: bad);
    }
  });

  test('update answer with a tampered link is dropped', () {
    const body = '{"tag_name":"v9.9.9","html_url":"https://github.com/TuncayKaynakkan/EduTrace/releases/tag/v9.9.9&calc"}';
    expect(UpdateService.parse(body, '1.0.0'), isNull);
  });
}

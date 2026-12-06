import 'package:edutrace/widgets/basit_markdown.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const taban = TextStyle(fontSize: 13);

  test('kalin isaretleri yildizsiz ve kalin gosterilir', () {
    final span = basitMarkdown('Selam **EduTrace** burada', taban);
    final duz = span.toPlainText();
    expect(duz, 'Selam EduTrace burada');
    final kalin = (span.children!.whereType<TextSpan>())
        .firstWhere((s) => s.text == 'EduTrace');
    expect(kalin.style!.fontWeight, FontWeight.w700);
  });

  test('madde ve baslik isaretleri temizlenir', () {
    final duz = basitMarkdown('### Baslik\n* bir\n- iki', taban).toPlainText();
    expect(duz, 'Baslik\n• bir\n• iki');
  });

  test('beklenmedik metin oldugu gibi kalir', () {
    final duz = basitMarkdown('2 * 3 = 6 ve **acik kalan', taban).toPlainText();
    expect(duz, '2 * 3 = 6 ve **acik kalan');
  });
}

import 'package:flutter/material.dart';

/// Turns the small Markdown subset the AI trainer writes into styled text.
///
/// Handles `#`/`##`/`###` headings, `*`/`-` bullets, `**bold**` and `` `code` ``. Anything else
/// is shown as plain text, so a model that writes something unexpected never breaks the dialog.
TextSpan basitMarkdown(String metin, TextStyle taban) {
  final children = <InlineSpan>[];
  final satirlar = metin.split('\n');
  for (var i = 0; i < satirlar.length; i++) {
    var satir = satirlar[i];
    var stil = taban;
    final baslik = RegExp(r'^\s{0,3}(#{1,4})\s+(.*)$').firstMatch(satir);
    if (baslik != null) {
      satir = baslik.group(2)!;
      stil = taban.copyWith(
        fontWeight: FontWeight.w700,
        fontSize: (taban.fontSize ?? 13.5) + 1.5,
        color: Colors.white,
      );
    } else {
      final madde = RegExp(r'^(\s*)[*\-]\s+(.*)$').firstMatch(satir);
      if (madde != null) satir = '${madde.group(1)}• ${madde.group(2)}';
    }
    children.addAll(_satiriBicimle(satir, stil));
    if (i < satirlar.length - 1) children.add(TextSpan(text: '\n', style: stil));
  }
  return TextSpan(style: taban, children: children);
}

List<InlineSpan> _satiriBicimle(String satir, TextStyle stil) {
  final sonuc = <InlineSpan>[];
  final desen = RegExp(r'\*\*(.+?)\*\*|`([^`]+)`');
  var son = 0;
  for (final m in desen.allMatches(satir)) {
    if (m.start > son) sonuc.add(TextSpan(text: satir.substring(son, m.start), style: stil));
    if (m.group(1) != null) {
      sonuc.add(TextSpan(
        text: m.group(1),
        style: stil.copyWith(fontWeight: FontWeight.w700, color: Colors.white),
      ));
    } else {
      sonuc.add(TextSpan(
        text: m.group(2),
        style: stil.copyWith(fontFamily: 'Consolas', fontFamilyFallback: const ['monospace']),
      ));
    }
    son = m.end;
  }
  if (son < satir.length) sonuc.add(TextSpan(text: satir.substring(son), style: stil));
  return sonuc;
}

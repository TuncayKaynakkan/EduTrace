import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';

import '../services/language_service.dart';
import '../services/socket_service.dart';
import '../theme.dart';

/// One page with the last 7 days: totals, the busiest days, the top sources and attack types.
class WeeklySummaryDialog extends StatefulWidget {
  const WeeklySummaryDialog({super.key});

  /// Opens the dialog and asks the engine for the summary.
  static Future<void> show(BuildContext context) {
    return showDialog<void>(
      context: context,
      builder: (_) => const WeeklySummaryDialog(),
    );
  }

  @override
  State<WeeklySummaryDialog> createState() => _WeeklySummaryDialogState();
}

class _WeeklySummaryDialogState extends State<WeeklySummaryDialog> {
  @override
  void initState() {
    super.initState();
    context.read<SocketService>().requestWeeklySummary();
  }

  static List<Map<dynamic, dynamic>> _list(Object? raw) =>
      raw is List ? raw.whereType<Map>().toList() : <Map>[];

  /// "Mon", "Pzt"... for an ISO date such as 2026-12-06.
  static String _weekday(String iso, bool en) {
    final date = DateTime.tryParse(iso);
    if (date == null) {
      return '';
    }
    const english = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const turkish = ['Pzt', 'Sal', 'Çar', 'Per', 'Cum', 'Cmt', 'Paz'];
    return (en ? english : turkish)[date.weekday - 1];
  }

  @override
  Widget build(BuildContext context) {
    final en = context.watch<LanguageService>().isEnglish;
    final summary = context.watch<SocketService>().weeklySummary;

    return AlertDialog(
      backgroundColor: AppColors.surface,
      title: Text(en ? 'Weekly summary' : 'Haftalık özet'),
      content: SizedBox(
        width: 520,
        height: 440,
        child: summary == null
            ? const Center(child: CircularProgressIndicator())
            : _Body(summary: summary, en: en),
      ),
      actions: [
        if (summary != null && summary['metin'] != null)
          TextButton.icon(
            onPressed: () => Clipboard.setData(ClipboardData(text: summary['metin'].toString())),
            icon: const Icon(Icons.copy, size: 16),
            label: Text(en ? 'Copy summary' : 'Özeti kopyala'),
          ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(en ? 'Close' : 'Kapat'),
        ),
      ],
    );
  }
}

class _Body extends StatelessWidget {
  const _Body({required this.summary, required this.en});

  final Map<String, dynamic> summary;
  final bool en;

  @override
  Widget build(BuildContext context) {
    final total = (summary['toplam'] as num?)?.toInt() ?? 0;
    final blocked = (summary['engellenen'] as num?)?.toInt() ?? 0;
    final sources = (summary['adres_sayisi'] as num?)?.toInt() ?? 0;
    final daily = _WeeklySummaryDialogState._list(summary['gunluk']);
    final types = _WeeklySummaryDialogState._list(summary['turler']);
    final addresses = _WeeklySummaryDialogState._list(summary['adresler']);

    if (total == 0) {
      return Center(
        child: Text(
          en ? 'No alerts in the last 7 days.' : 'Son 7 günde hiç alarm olmadı.',
          style: const TextStyle(color: AppColors.textSecondary),
        ),
      );
    }

    final peak = daily.fold<int>(1, (m, d) {
      final n = (d['adet'] as num?)?.toInt() ?? 0;
      return n > m ? n : m;
    });

    return ListView(
      children: [
        Row(
          children: [
            _Figure(value: '$total', label: en ? 'alerts' : 'alarm'),
            _Figure(value: '$blocked', label: en ? 'blocked' : 'engellendi'),
            _Figure(value: '$sources', label: en ? 'sources' : 'kaynak'),
          ],
        ),
        const SizedBox(height: 18),
        SizedBox(
          height: 110,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              for (final d in daily)
                Expanded(
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4),
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: [
                        Text('${d['adet']}', style: const TextStyle(fontSize: 11)),
                        const SizedBox(height: 2),
                        Container(
                          height: 4 + 64 * (((d['adet'] as num?)?.toInt() ?? 0) / peak),
                          decoration: BoxDecoration(
                            color: AppColors.accent.withValues(alpha: 0.8),
                            borderRadius: BorderRadius.circular(3),
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          _WeeklySummaryDialogState._weekday(d['tarih']?.toString() ?? '', en),
                          style: const TextStyle(fontSize: 10, color: AppColors.textSecondary),
                        ),
                      ],
                    ),
                  ),
                ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        _Section(title: en ? 'Most active sources' : 'En çok gelen adresler'),
        for (final a in addresses)
          ListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            leading: Icon(
              a['engellendi'] == true ? Icons.block : Icons.visibility_outlined,
              size: 16,
              color: a['engellendi'] == true ? AppColors.danger : AppColors.warning,
            ),
            title: Text('${a['ip']}', style: const TextStyle(fontFamily: 'Consolas', fontSize: 13)),
            trailing: Text('${a['adet']}', style: const TextStyle(color: AppColors.textSecondary)),
          ),
        const SizedBox(height: 8),
        _Section(title: en ? 'Most common attack types' : 'En sık görülen saldırı türleri'),
        for (final t in types)
          ListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            title: Text('${t['tur']}', style: const TextStyle(fontSize: 13)),
            trailing: Text('${t['adet']}', style: const TextStyle(color: AppColors.textSecondary)),
          ),
        const SizedBox(height: 8),
        Text(
          _comparison(summary, en),
          style: const TextStyle(fontSize: 12, color: AppColors.textSecondary),
        ),
      ],
    );
  }

  static String _comparison(Map<String, dynamic> summary, bool en) {
    final now = (summary['toplam'] as num?)?.toInt() ?? 0;
    final before = (summary['onceki_toplam'] as num?)?.toInt() ?? 0;
    if (before == 0) {
      return en ? 'No data for the week before to compare.' : 'Karşılaştırmak için önceki hafta verisi yok.';
    }
    final change = ((now - before) * 100 / before).round();
    if (change == 0) {
      return en ? 'Same as the week before ($before alerts).' : 'Önceki haftayla aynı ($before alarm).';
    }
    return en
        ? '${change.abs()}% ${change > 0 ? 'more' : 'fewer'} than the week before ($before alerts).'
        : 'Önceki haftadan %${change.abs()} ${change > 0 ? 'fazla' : 'az'} ($before alarm).';
  }
}

class _Figure extends StatelessWidget {
  const _Figure({required this.value, required this.label});

  final String value;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Expanded(
      child: Column(
        children: [
          Text(value, style: const TextStyle(fontSize: 26, fontWeight: FontWeight.bold)),
          Text(label, style: const TextStyle(fontSize: 12, color: AppColors.textSecondary)),
        ],
      ),
    );
  }
}

class _Section extends StatelessWidget {
  const _Section({required this.title});

  final String title;

  @override
  Widget build(BuildContext context) =>
      Text(title, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: AppColors.textSecondary));
}

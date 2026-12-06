import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../services/socket_service.dart';
import '../theme.dart';

/// Alerts grouped into incidents: one row per incident, expandable to its timeline.
class IncidentList extends StatelessWidget {
  const IncidentList({super.key, required this.incidents, required this.english});

  final List<Map<String, dynamic>> incidents;
  final bool english;

  static String _two(int v) => v.toString().padLeft(2, '0');
  static DateTime _dt(num seconds) => DateTime.fromMillisecondsSinceEpoch((seconds * 1000).round());
  static String _day(DateTime t) => '${t.year}-${_two(t.month)}-${_two(t.day)}';
  static String _hm(DateTime t) => '${_two(t.hour)}:${_two(t.minute)}';
  static String _hms(DateTime t) => '${_hm(t)}:${_two(t.second)}';

  /// "2026-11-29 10:42", or "2026-11-29 10:42 - 10:47" when the incident lasted minutes.
  static String range(num start, num end) {
    final a = _dt(start);
    final b = _dt(end);
    final from = '${_day(a)} ${_hm(a)}';
    if (_day(a) == _day(b)) {
      return _hm(a) == _hm(b) ? from : '$from - ${_hm(b)}';
    }
    return '$from - ${_day(b)} ${_hm(b)}';
  }

  /// "SYN Flood +1 more - 198.51.100.1": the commonest type, then the address.
  static String title(Map<String, dynamic> incident, bool english) {
    final ip = incident['ip']?.toString() ?? '';
    final types = incident['turler'];
    final list = types is List ? types.whereType<Map>().toList() : <Map>[];
    if (list.isEmpty) {
      return ip;
    }
    final first = list.first['tur']?.toString() ?? '';
    final extra = list.length - 1;
    final more = extra > 0 ? (english ? ' +$extra more' : ' +$extra tür daha') : '';
    return '$first$more - $ip';
  }

  @override
  Widget build(BuildContext context) {
    return ListView.builder(
      itemCount: incidents.length,
      itemBuilder: (_, i) => _IncidentTile(incident: incidents[i], english: english),
    );
  }
}

class _IncidentTile extends StatelessWidget {
  const _IncidentTile({required this.incident, required this.english});

  final Map<String, dynamic> incident;
  final bool english;

  /// Whitelisting hides every later alert from the address, so it is asked first.
  Future<void> _confirmWhitelist(BuildContext context, String ip) async {
    if (ip.isEmpty) {
      return;
    }
    final socket = context.read<SocketService>();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: Text(english ? 'Add to whitelist?' : 'Beyaz listeye eklensin mi?'),
        content: Text(
          english
              ? 'Alerts from $ip will no longer be shown or blocked. Only add an address you recognise. '
                  'You can remove it again under Notifications & whitelist.'
              : '$ip adresinden gelen alarmlar artık gösterilmeyecek ve engellenmeyecek. Yalnızca tanıdığınız '
                  'bir adresi ekleyin. Bildirim ve beyaz liste bölümünden tekrar çıkarabilirsiniz.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(english ? 'Cancel' : 'Vazgeç'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(english ? 'Add' : 'Ekle'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      socket.addToWhitelist(ip);
    }
  }

  @override
  Widget build(BuildContext context) {
    final blocked = incident['engellendi'] == true;
    final count = (incident['adet'] as num?)?.toInt() ?? 0;
    final start = incident['baslangic'] as num? ?? 0;
    final end = incident['bitis'] as num? ?? start;
    final timeline = incident['zaman_cizelgesi'];
    final alerts = timeline is List ? timeline.whereType<Map>().toList() : <Map>[];
    final cut = incident['cizelge_kesildi'] == true;

    return ExpansionTile(
      shape: const Border(),
      collapsedShape: const Border(),
      tilePadding: const EdgeInsets.symmetric(horizontal: 8),
      leading: Icon(
        blocked ? Icons.block : Icons.visibility_outlined,
        color: blocked ? AppColors.danger : AppColors.warning,
        size: 18,
      ),
      title: Text(IncidentList.title(incident, english), style: const TextStyle(fontSize: 13)),
      subtitle: Text(
        '$count ${english ? (count == 1 ? 'alert' : 'alerts') : 'alarm'} · ${IncidentList.range(start, end)}',
        style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
      ),
      children: [
        Align(
          alignment: Alignment.centerLeft,
          child: Padding(
            padding: const EdgeInsets.only(left: 40),
            child: TextButton.icon(
              onPressed: () => _confirmWhitelist(context, incident['ip']?.toString() ?? ''),
              icon: const Icon(Icons.verified_user_outlined, size: 16),
              label: Text(english ? 'I know this address' : 'Bu adresi tanıyorum'),
            ),
          ),
        ),
        for (final a in alerts)
          ListTile(
            dense: true,
            contentPadding: const EdgeInsets.only(left: 48, right: 8),
            title: Text('${a['saldiri_turu']}', style: const TextStyle(fontSize: 12)),
            subtitle: Text(
              '${a['islem']}',
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
            ),
            trailing: Text(
              IncidentList._hms(IncidentList._dt(a['zaman'] as num? ?? 0)),
              style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
            ),
          ),
        if (cut)
          Padding(
            padding: const EdgeInsets.only(left: 48, right: 8, bottom: 8),
            child: Text(
              english
                  ? 'Showing the newest ${alerts.length} of $count alerts.'
                  : '$count alarmın en yeni ${alerts.length} tanesi gösteriliyor.',
              style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
            ),
          ),
      ],
    );
  }
}

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../services/language_service.dart';
import '../services/socket_service.dart';
import '../theme.dart';

/// Windows notification switch and the whitelist of addresses whose alerts are ignored.
class ProtectionSettingsDialog extends StatefulWidget {
  const ProtectionSettingsDialog({super.key});

  /// Opens the dialog and asks the engine for the current settings.
  static Future<void> show(BuildContext context) {
    return showDialog<void>(
      context: context,
      builder: (_) => const ProtectionSettingsDialog(),
    );
  }

  @override
  State<ProtectionSettingsDialog> createState() => _ProtectionSettingsDialogState();
}

class _ProtectionSettingsDialogState extends State<ProtectionSettingsDialog> {
  final _address = TextEditingController();
  final _note = TextEditingController();

  @override
  void initState() {
    super.initState();
    final socket = context.read<SocketService>();
    socket.requestToastSetting();
    socket.requestWhitelist();
  }

  @override
  void dispose() {
    _address.dispose();
    _note.dispose();
    super.dispose();
  }

  void _add() {
    final value = _address.text.trim();
    if (value.isEmpty) {
      return;
    }
    context.read<SocketService>().addToWhitelist(value, note: _note.text.trim());
    _address.clear();
    _note.clear();
  }

  @override
  Widget build(BuildContext context) {
    final en = context.watch<LanguageService>().isEnglish;
    final socket = context.watch<SocketService>();
    final entries = socket.whitelist;

    return AlertDialog(
      backgroundColor: AppColors.surface,
      title: Text(en ? 'Protection settings' : 'Koruma ayarları'),
      content: SizedBox(
        width: 520,
        height: 480,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(en ? 'Windows notification' : 'Windows bildirimi'),
              subtitle: Text(
                socket.toastSupported
                    ? (en
                        ? 'Shows a notification when an attack is stopped.'
                        : 'Bir saldırı engellendiğinde bildirim gösterir.')
                    : (en ? 'Only available on Windows.' : 'Yalnızca Windows\'ta kullanılabilir.'),
                style: const TextStyle(fontSize: 12, color: AppColors.textSecondary),
              ),
              value: socket.toastEnabled,
              onChanged: socket.toastSupported ? socket.setToastEnabled : null,
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: OutlinedButton.icon(
                onPressed: socket.toastSupported ? socket.sendToastTest : null,
                icon: const Icon(Icons.notifications_active_outlined, size: 16),
                label: Text(en ? 'Send test notification' : 'Test bildirimi gönder'),
              ),
            ),
            const Divider(height: 28),
            Text(
              en ? 'Whitelist' : 'Beyaz liste',
              style: const TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 4),
            Text(
              en
                  ? 'Alerts from these addresses are ignored. Add a router, a NAS or a '
                      'computer you know. IP or network (CIDR), for example 192.168.1.0/24.'
                  : 'Bu adreslerden gelen alarmlar yok sayılır. Tanıdığınız bir router, NAS ya da '
                      'bilgisayarı ekleyin. IP veya ağ (CIDR), örneğin 192.168.1.0/24.',
              style: const TextStyle(fontSize: 12, color: AppColors.textSecondary),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  flex: 3,
                  child: TextField(
                    controller: _address,
                    onSubmitted: (_) => _add(),
                    decoration: InputDecoration(
                      isDense: true,
                      labelText: en ? 'IP or network' : 'IP veya ağ',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  flex: 2,
                  child: TextField(
                    controller: _note,
                    maxLength: 80,
                    onSubmitted: (_) => _add(),
                    decoration: InputDecoration(
                      isDense: true,
                      counterText: '',
                      labelText: en ? 'Note (optional)' : 'Not (isteğe bağlı)',
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(onPressed: _add, child: Text(en ? 'Add' : 'Ekle')),
              ],
            ),
            const SizedBox(height: 8),
            Expanded(
              child: entries.isEmpty
                  ? Center(
                      child: Text(
                        en ? 'The whitelist is empty.' : 'Beyaz liste boş.',
                        style: const TextStyle(color: AppColors.textSecondary),
                      ),
                    )
                  : ListView.separated(
                      itemCount: entries.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (_, i) {
                        final entry = entries[i]['girdi']?.toString() ?? '';
                        final note = entries[i]['not']?.toString() ?? '';
                        return ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          title: Text(entry, style: const TextStyle(fontFamily: 'Consolas')),
                          subtitle: note.isEmpty
                              ? null
                              : Text(
                                  note,
                                  style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
                                ),
                          trailing: IconButton(
                            tooltip: en ? 'Remove' : 'Kaldır',
                            icon: const Icon(Icons.close, size: 16, color: AppColors.textSecondary),
                            onPressed: () => socket.removeFromWhitelist(entry),
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(en ? 'Close' : 'Kapat'),
        ),
      ],
    );
  }
}

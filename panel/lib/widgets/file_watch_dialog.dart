import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../services/language_service.dart';
import '../services/socket_service.dart';
import '../theme.dart';

/// File watcher: an opt-in screen that says what it does, then lists flagged files and the quarantine.
class FileWatchDialog extends StatefulWidget {
  const FileWatchDialog({super.key});

  /// Opens the dialog and asks the engine for the current state.
  static Future<void> show(BuildContext context) {
    return showDialog<void>(
      context: context,
      builder: (_) => const FileWatchDialog(),
    );
  }

  @override
  State<FileWatchDialog> createState() => _FileWatchDialogState();
}

class _FileWatchDialogState extends State<FileWatchDialog> {
  @override
  void initState() {
    super.initState();
    context.read<SocketService>().requestFileWatch();
  }

  @override
  Widget build(BuildContext context) {
    final en = context.watch<LanguageService>().isEnglish;
    final socket = context.watch<SocketService>();

    return AlertDialog(
      backgroundColor: AppColors.surface,
      title: Text(en ? 'File watch' : 'Dosya izleme'),
      content: SizedBox(
        width: 560,
        height: 500,
        child: socket.fileWatchEnabled ? _Active(socket: socket, en: en) : _Intro(socket: socket, en: en),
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

/// What the watcher does and does not do; shown until the user switches it on.
class _Intro extends StatelessWidget {
  const _Intro({required this.socket, required this.en});

  final SocketService socket;
  final bool en;

  @override
  Widget build(BuildContext context) {
    const small = TextStyle(fontSize: 12.5, color: AppColors.textSecondary, height: 1.45);
    final points = en
        ? const [
            'Looks at new programs, documents and archives that arrive from anywhere: '
                'downloads, USB sticks, Bluetooth, copy and paste.',
            'Compares only the file\'s fingerprint (SHA-256) with a list of known malware kept on this computer. '
                'File contents and fingerprints never leave it.',
            'If one matches you get a warning and can move the file to quarantine. '
                'Nothing is deleted or moved without your click, and quarantine can be undone.',
            'This is not an antivirus. It cannot catch new or unknown malware, so keep Windows '
                'Defender (or your antivirus) on.',
          ]
        : const [
            'Her yerden gelen yeni programlara, belgelere ve arşivlere bakar: '
                'indirme, USB bellek, Bluetooth, kopyala-yapıştır.',
            'Dosyanın yalnızca parmak izini (SHA-256) bu bilgisayarda tutulan bilinen zararlı yazılım '
                'listesiyle karşılaştırır. Dosya içeriği ve parmak izi bilgisayardan çıkmaz.',
            'Biri eşleşirse uyarı alırsınız ve dosyayı karantinaya alabilirsiniz. '
                'Siz tıklamadan hiçbir şey silinmez veya taşınmaz, karantina geri alınabilir.',
            'Bu bir antivirüs değildir. Yeni veya bilinmeyen zararlıları yakalayamaz; Windows '
                'Defender\'ı (veya antivirüsünüzü) açık tutun.',
          ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // Scrolls on a small window instead of overflowing; the button below stays in view
        Expanded(
          child: ListView(
            children: [
              Text(
                en ? 'Off until you turn it on' : 'Siz açana kadar kapalı',
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 10),
              for (final point in points)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Padding(
                        padding: EdgeInsets.only(top: 3, right: 8),
                        child: Icon(Icons.check_circle_outline, size: 14, color: AppColors.accent),
                      ),
                      Expanded(child: Text(point, style: small)),
                    ],
                  ),
                ),
            ],
          ),
        ),
        if (!socket.fileWatchSupported)
          Text(
            en ? 'Only available on Windows.' : 'Yalnızca Windows\'ta kullanılabilir.',
            style: const TextStyle(color: AppColors.warning),
          ),
        const SizedBox(height: 8),
        FilledButton.icon(
          onPressed: socket.fileWatchSupported ? () => socket.setFileWatchEnabled(true) : null,
          icon: const Icon(Icons.find_in_page_outlined, size: 18),
          label: Text(en ? 'Turn on file watch' : 'Dosya izlemeyi aç'),
        ),
      ],
    );
  }
}

class _Active extends StatelessWidget {
  const _Active({required this.socket, required this.en});

  final SocketService socket;
  final bool en;

  @override
  Widget build(BuildContext context) {
    final alerts = socket.fileAlerts;
    final quarantined = socket.quarantined;
    final quarantinedHashes = {for (final q in quarantined) q['sha256']?.toString()};
    final open = alerts.where((a) => !quarantinedHashes.contains(a['sha256']?.toString())).toList();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(en ? 'File watch is on' : 'Dosya izleme açık'),
          subtitle: Text(
            en
                ? '${socket.fileWatchScanned} files checked · ${socket.fileWatchHashes} known hashes'
                : '${socket.fileWatchScanned} dosya kontrol edildi · ${socket.fileWatchHashes} bilinen özet',
            style: const TextStyle(fontSize: 12, color: AppColors.textSecondary),
          ),
          value: true,
          onChanged: socket.setFileWatchEnabled,
        ),
        const Divider(height: 20),
        Text(
          en ? 'Warnings' : 'Uyarılar',
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Expanded(
          flex: 3,
          child: open.isEmpty
              ? Center(
                  child: Text(
                    en ? 'No suspicious files found.' : 'Şüpheli dosya bulunmadı.',
                    style: const TextStyle(color: AppColors.textSecondary),
                  ),
                )
              : ListView.separated(
                  itemCount: open.length,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (_, i) {
                    final a = open[i];
                    final removable = a['kaynak'] == 'surucu';
                    return ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: const Icon(Icons.warning_amber_rounded, color: AppColors.danger),
                      title: Text(a['ad']?.toString() ?? ''),
                      subtitle: Text(
                        '${a['tespit'] ?? ''}${removable ? (en ? ' · removable drive' : ' · çıkarılabilir sürücü') : ''}\n'
                        '${a['yol'] ?? ''}',
                        style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
                      ),
                      isThreeLine: true,
                      trailing: OutlinedButton(
                        onPressed: () => socket.quarantineFile(
                          a['yol']?.toString() ?? '',
                          a['sha256']?.toString() ?? '',
                        ),
                        child: Text(en ? 'Quarantine' : 'Karantinaya al'),
                      ),
                    );
                  },
                ),
        ),
        const Divider(height: 20),
        Text(
          en ? 'Quarantine' : 'Karantina',
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Expanded(
          flex: 2,
          child: quarantined.isEmpty
              ? Center(
                  child: Text(
                    en ? 'Quarantine is empty.' : 'Karantina boş.',
                    style: const TextStyle(color: AppColors.textSecondary),
                  ),
                )
              : ListView.separated(
                  itemCount: quarantined.length,
                  separatorBuilder: (_, _) => const Divider(height: 1),
                  itemBuilder: (_, i) {
                    final q = quarantined[i];
                    return ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text(q['ad']?.toString() ?? ''),
                      subtitle: Text(
                        q['yol']?.toString() ?? '',
                        style: const TextStyle(fontSize: 11, color: AppColors.textSecondary),
                      ),
                      trailing: TextButton(
                        onPressed: () => socket.restoreQuarantined(q['kimlik']?.toString() ?? ''),
                        child: Text(en ? 'Restore' : 'Geri al'),
                      ),
                    );
                  },
                ),
        ),
        const Divider(height: 20),
        Text(
          en ? 'Defender and running programs' : 'Defender ve çalışan programlar',
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 4),
        Expanded(
          flex: 2,
          child: !socket.fileWatchAdvanced
              ? Center(
                  child: Text(
                    en
                        ? 'Defender results and matching running programs are part of EduTrace Pro.'
                        : 'Defender sonuçları ve çalışan programlarla eşleştirme EduTrace Pro ile gelir.',
                    textAlign: TextAlign.center,
                    style: const TextStyle(fontSize: 12, color: AppColors.textSecondary),
                  ),
                )
              : _Advanced(socket: socket, en: en),
        ),
      ],
    );
  }
}

/// Pro: what Defender already found, and running programs that are a flagged file.
class _Advanced extends StatelessWidget {
  const _Advanced({required this.socket, required this.en});

  final SocketService socket;
  final bool en;

  @override
  Widget build(BuildContext context) {
    const small = TextStyle(fontSize: 11, color: AppColors.textSecondary);
    final detections = socket.defenderDetections;
    final matches = socket.processMatches;
    if (detections.isEmpty && matches.isEmpty) {
      return Center(
        child: Text(
          en ? 'Nothing found.' : 'Bir şey bulunmadı.',
          style: const TextStyle(color: AppColors.textSecondary),
        ),
      );
    }
    return ListView(
      children: [
        for (final m in matches)
          ListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            leading: const Icon(Icons.lan_outlined, color: AppColors.danger),
            title: Text(
              en
                  ? '${m['ad']} is running and talking to the internet'
                  : '${m['ad']} çalışıyor ve internetle konuşuyor',
            ),
            subtitle: Text(
              '${(m['uzak_adresler'] is List ? (m['uzak_adresler'] as List).join(', ') : '')}\n${m['yol'] ?? ''}',
              style: small,
            ),
            isThreeLine: true,
          ),
        for (final d in detections)
          ListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            leading: const Icon(Icons.shield_outlined, color: AppColors.warning),
            title: Text(d['tehdit']?.toString() ?? ''),
            subtitle: Text(
              '${d['yol'] ?? ''}${d['islem_yapildi'] == true ? (en ? ' · Defender acted' : ' · Defender işlem yaptı') : ''}',
              style: small,
            ),
          ),
      ],
    );
  }
}

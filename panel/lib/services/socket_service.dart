import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:socket_io_client/socket_io_client.dart' as io;

import '../models/active_app.dart';
import '../models/threat_report.dart';
import '../models/traffic_entry.dart';
/// What the header badge says about protection.
///
/// "Connected" alone is not protection: the engine can be up while its detection loop
/// stalled or the capture driver is missing.
enum ProtectionStatus { connecting, active, degraded, overloaded, stalled, npcapMissing }

/// Manages Socket.IO communication with the EduTrace Python backend.
///
/// Only the engine on this machine (127.0.0.1) is used. The panel never scans
/// the LAN: that looked like a port scan on company networks and would have
/// handed the auth token to whichever host answered first.
class SocketService extends ChangeNotifier {
  SocketService();

  /// Name of the scheduled task that runs the engine elevated and hidden.
  static const String engineTaskName = 'EduTraceEngine';

  io.Socket? _socket;
  bool _isConnecting = false;
  bool _disposed = false;
  bool _engineStartAttempted = false;
  Timer? _retryTimer;
  static const Duration _retryDelay = Duration(seconds: 3);

  static const int _maxTrafficEntries = 40;
  static const int _maxThreatHistory = 50;

  bool _isConnected = false;
  // Engine heartbeat (event "motor_sagligi"); unknown for engines that do not send it
  bool _healthKnown = false;
  bool _detectionRunning = true;
  bool _overloaded = false;
  bool _npcapMissing = false;
  String _healthError = '';
  final Map<String, TrafficEntry> _trafficByIp = {};
  final List<ActiveApp> _activeApps = [];
  final List<ThreatReport> _threatHistory = [];
  ThreatReport? _latestThreatReport;
  int _totalPackets = 0;

  /// Whether the dashboard is connected to the backend.
  bool get isConnected => _isConnected;

  /// Last error the engine reported while analysing traffic, empty when healthy.
  String get healthError => _healthError;

  /// Whether detection is really working, derived from the engine heartbeat.
  ProtectionStatus get protectionStatus {
    if (!_isConnected) {
      return ProtectionStatus.connecting;
    }
    if (!_healthKnown) {
      return ProtectionStatus.active;
    }
    if (_npcapMissing) {
      return ProtectionStatus.npcapMissing;
    }
    if (!_detectionRunning) {
      return ProtectionStatus.stalled;
    }
    if (_healthError.isNotEmpty) {
      return ProtectionStatus.degraded;
    }
    if (_overloaded) {
      return ProtectionStatus.overloaded;
    }
    return ProtectionStatus.active;
  }

  /// Unique remote hosts, most recently seen first.
  List<TrafficEntry> get trafficEntries {
    final list = _trafficByIp.values.toList()
      ..sort((a, b) => b.lastSeen.compareTo(a.lastSeen));
    return List.unmodifiable(list);
  }

  /// Active network processes reported by the backend.
  List<ActiveApp> get activeApps => List.unmodifiable(_activeApps);

  /// All threats handled during this session, newest first.
  List<ThreatReport> get threatHistory => List.unmodifiable(_threatHistory);

  /// Most recent threat report, if any.
  ThreatReport? get latestThreatReport => _latestThreatReport;

  /// Total number of packets observed this session.
  int get totalPackets => _totalPackets;

  /// Number of threats handled this session.
  int get threatCount => _threatHistory.length;

  /// Number of distinct remote hosts seen this session.
  int get uniqueHostCount => _trafficByIp.length;

  /// Starts subnet discovery and connects to the first available backend.
  ///
  /// If no backend is found, tries to start the installed engine once and
  /// then retries every few seconds until one appears.
  Process? _engineProcess;

  /// Tests if local backend is responding on port 5000.
  Future<String?> _checkLocalBackend() async {
    try {
      final s = await Socket.connect(
        '127.0.0.1',
        5000,
        timeout: const Duration(milliseconds: 350),
      );
      await s.close();
      return 'http://127.0.0.1:5000';
    } catch (_) {
      return null;
    }
  }

  /// Connects to the backend engine. Automatically launches the local engine
  /// if it is not already running.
  Future<void> connect() async {
    if (_isConnecting || _isConnected || _disposed) {
      return;
    }

    _isConnecting = true;

    // 1. Check if backend is already listening locally
    var backendUrl = await _checkLocalBackend();

    // 2. The installer and Windows logon start the engine together with the
    // panel; give it a moment before starting a second copy (or a UAC prompt).
    if (backendUrl == null && !_engineStartAttempted) {
      for (var i = 0; i < 12 && backendUrl == null && !_disposed; i++) {
        await Future.delayed(const Duration(milliseconds: 250));
        backendUrl = await _checkLocalBackend();
      }
    }

    // 3. Still not running: start the engine
    if (backendUrl == null && Platform.isWindows) {
      await _tryStartEngine();
      // Poll every 250ms for up to 4 seconds for backend to be ready
      for (var i = 0; i < 16; i++) {
        if (_disposed) break;
        await Future.delayed(const Duration(milliseconds: 250));
        backendUrl = await _checkLocalBackend();
        if (backendUrl != null) break;
      }
    }

    _isConnecting = false;

    if (_disposed) {
      return;
    }

    if (backendUrl == null) {
      notifyListeners();
      _retryTimer?.cancel();
      _retryTimer = Timer(_retryDelay, connect);
      return;
    }

    _startSocket(backendUrl);
  }

  /// Locates and launches EduTraceEngine.exe in the background.
  Future<void> _tryStartEngine() async {
    if (_engineStartAttempted || !Platform.isWindows) {
      return;
    }
    _engineStartAttempted = true;

    try {
      final appDir = File(Platform.resolvedExecutable).parent;

      // Installed layout: <appDir>\..\engine\EduTraceEngine.exe. The engine must
      // run elevated (packet capture, firewall, and only admins may write
      // %PROGRAMDATA%\EduTrace). Starting the exe directly gives an unelevated
      // engine that cannot write auth.token yet takes the single-instance lock,
      // so the panel could never connect. The scheduled task starts it elevated
      // without a prompt; if the task is missing, ask for elevation once.
      final installedExe = File('${appDir.parent.path}\\engine\\EduTraceEngine.exe');
      if (installedExe.existsSync()) {
        final task = await Process.run('schtasks', ['/run', '/tn', engineTaskName]);
        if (task.exitCode != 0) {
          await Process.run('powershell', [
            '-NoProfile',
            '-Command',
            "Start-Process -FilePath '${installedExe.path.replaceAll("'", "''")}' -WorkingDirectory '${installedExe.parent.path.replaceAll("'", "''")}' -Verb RunAs",
          ]);
        }
        return;
      }

      final candidates = [
        // Dev build layout: <project>\installer\build\EduTraceEngine\EduTraceEngine.exe
        File('${appDir.parent.parent.parent.parent.path}\\installer\\build\\EduTraceEngine\\EduTraceEngine.exe'),
        // Same folder:
        File('${appDir.path}\\EduTraceEngine.exe'),
      ];

      for (final engineExe in candidates) {
        if (engineExe.existsSync()) {
          _engineProcess = await Process.start(
            engineExe.path,
            [],
            mode: ProcessStartMode.detached,
          );
          return;
        }
      }

      // Development python script fallback
      final pyScript = File('${appDir.parent.parent.parent.parent.path}\\backend\\edutrace_ultimate.py');
      if (pyScript.existsSync()) {
        _engineProcess = await Process.start(
          'python',
          [pyScript.path],
          mode: ProcessStartMode.detached,
        );
        return;
      }

      // Try scheduled task as fallback
      await Process.run('schtasks', ['/run', '/tn', engineTaskName]);
    } catch (_) {
      // Best effort
    }
  }

  /// Reads the per-run secret the engine writes to %PROGRAMDATA%\EduTrace\auth.token.
  ///
  /// Read on every (re)connect because the engine creates a new token each start.
  static String _readAuthToken() {
    try {
      final root = Platform.environment['PROGRAMDATA'] ??
          Platform.environment['HOME'] ??
          '.';
      final sep = Platform.pathSeparator;
      final file = File('$root${sep}EduTrace${sep}auth.token');
      return file.existsSync() ? file.readAsStringSync().trim() : '';
    } catch (e) {
      debugPrint('[SocketService] Auth token read error: $e');
      return '';
    }
  }

  void _startSocket(String backendUrl) {
    _socket?.dispose();

    final socket = io.io(
      backendUrl,
      io.OptionBuilder()
          .setTransports(['websocket'])
          .setAuthFn((callback) => callback({'token': _readAuthToken()}))
          .enableAutoConnect()
          .build(),
    );
    _socket = socket;

    socket.onConnect((_) {
      _isConnected = true;
      if (_lastLicense != null) {
        _socket?.emit('lisans_durumu', _lastLicense);
      }
      if (_lastLangCode != null) {
        _socket?.emit('dil_degistir', {'dil': _lastLangCode});
      }
      notifyListeners();
    });

    socket.onDisconnect((_) {
      _isConnected = false;
      _healthKnown = false;
      notifyListeners();
    });

    socket.on('temiz_trafik', (data) {
      if (data is! Map) {
        return;
      }

      final entry = TrafficEntry.fromJson(Map<String, dynamic>.from(data));
      final existing = _trafficByIp[entry.ip];
      _trafficByIp[entry.ip] = existing == null ? entry : existing.merge(entry);
      _totalPackets += entry.packetCount;

      if (_trafficByIp.length > _maxTrafficEntries) {
        final oldest = trafficEntries.last;
        _trafficByIp.remove(oldest.ip);
      }
      notifyListeners();
    });

    socket.on('aktif_uygulamalar', (data) {
      if (data is! List) {
        return;
      }

      _activeApps
        ..clear()
        ..addAll(
          data.map(
            (item) => ActiveApp.fromJson(Map<String, dynamic>.from(item as Map)),
          ),
        );
      notifyListeners();
    });

    socket.on('islem_sonucu', (data) {
      if (data is! Map) {
        return;
      }

      final report = ThreatReport.fromJson(Map<String, dynamic>.from(data));
      _latestThreatReport = report;
      _threatHistory.insert(0, report);
      if (_threatHistory.length > _maxThreatHistory) {
        _threatHistory.removeLast();
      }
      notifyListeners();
    });

    socket.on('pro_durumu', (data) {
      if (data is! Map) {
        return;
      }
      _engineIsPro = data['is_pro'] == true;
      final bildirim = data['bildirim'];
      if (bildirim is Map) {
        _notificationSettings = Map<String, dynamic>.from(bildirim);
      }
      final oto = data['oto'];
      if (oto is Map) {
        _autoResponse = Map<String, dynamic>.from(oto);
      }
      final kurallar = data['kurallar'];
      if (kurallar is Map) {
        _rules = Map<String, dynamic>.from(kurallar);
      }
      notifyListeners();
    });

    socket.on('motor_sagligi', (data) {
      if (data is Map) {
        _healthKnown = true;
        _detectionRunning = data['calisiyor'] == true;
        _overloaded = data['asiri_yuk'] == true;
        _npcapMissing = data['npcap_yok'] == true;
        _healthError = (data['hata'] ?? '').toString();
        notifyListeners();
      }
    });

    socket.on('ai_durumu', (data) {
      if (data is Map) {
        _aiKeySet = data['anahtar_var'] == true;
        notifyListeners();
      }
    });

    socket.on('gecmis', (data) {
      if (data is Map) {
        applyHistory(data);
      }
    });

    socket.on('engellenenler', (data) {
      if (data is! List) {
        return;
      }
      _blockedIps = data.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList();
      notifyListeners();
    });

    socket.on('rapor', (data) {
      if (data is Map) {
        _saveReport(Map<String, dynamic>.from(data));
      }
    });

    socket.on('islem_bildirimi', (data) {
      if (data is! Map) {
        return;
      }
      _lastNotification = Map<String, dynamic>.from(data);
      notifyListeners();
    });

    socket.on('beyaz_liste', (data) {
      if (data is List) {
        applyWhitelist(data);
      }
    });

    socket.on('bildirim_ayari', (data) {
      if (data is Map) {
        applyToastSetting(data);
      }
    });

    socket.on('bildirim_denendi', (data) {
      final shown = data is Map && data['gosterildi'] == true;
      final en = _lastLangCode == 'en';
      _lastNotification = {
        'durum': shown ? 'basarili' : 'hata',
        'mesaj': shown
            ? (en ? 'Test notification sent.' : 'Test bildirimi gönderildi.')
            : (en
                ? 'The notification could not be shown. Check Windows notification settings.'
                : 'Bildirim gösterilemedi. Windows bildirim ayarlarını kontrol edin.'),
      };
      notifyListeners();
    });

    socket.on('haftalik_ozet', (data) {
      if (data is Map) {
        applyWeeklySummary(data);
      }
    });

    socket.on('dosya_izleme', (data) {
      if (data is Map) {
        applyFileWatch(data);
      }
    });

    socket.on('dosya_uyarisi', (data) {
      if (data is! Map) {
        return;
      }
      final en = _lastLangCode == 'en';
      final name = data['ad']?.toString() ?? '';
      _lastNotification = {
        'durum': 'hata',
        'mesaj': en ? 'Suspicious file: $name' : 'Şüpheli dosya: $name',
      };
      requestFileWatch();
      notifyListeners();
    });
  }

  Map<String, dynamic>? _lastNotification;

  /// Last user notification from manual actions (terminate process, block IP).
  Map<String, dynamic>? get lastNotification => _lastNotification;

  /// Clears notification after displaying it.
  void clearNotification() {
    _lastNotification = null;
  }

  /// Sends request to terminate process(es) by PID.
  void terminateProcess(String appName, List<int> pids) {
    if (_socket != null && _isConnected) {
      _socket!.emit('surec_sonlandir', {'ad': appName, 'pids': pids});
    }
  }

  /// Sends request to block an IP address on Windows Firewall.
  void blockIp(String ip) {
    if (_socket != null && _isConnected) {
      _socket!.emit('ip_engelle', {'ip': ip});
    }
  }

  Map<String, String>? _lastLicense;
  String? _lastLangCode;
  bool _engineIsPro = false;
  Map<String, dynamic> _notificationSettings = {};

  /// Whether the engine itself verified the Pro license with Polar.
  bool get engineIsPro => _engineIsPro;

  /// Notification settings from the engine; secrets only as `*_tanimli` flags.
  Map<String, dynamic> get notificationSettings => Map.unmodifiable(_notificationSettings);

  /// Forwards the license key so the engine can verify it on its own.
  ///
  /// The engine never trusts an `is_pro` flag from the panel.
  void notifyLicense(String? licenseKey, String? instanceId) {
    _lastLicense = {
      'license_key': licenseKey ?? '',
      'instance_id': instanceId ?? '',
    };
    if (_socket != null && _isConnected) {
      _socket!.emit('lisans_durumu', _lastLicense);
    }
  }

  /// Pro: saves Telegram / e-mail settings in the engine. Empty secrets keep the stored value.
  void saveNotificationSettings(Map<String, dynamic> settings) {
    if (_socket != null && _isConnected) {
      _socket!.emit('bildirim_ayarla', settings);
    }
  }

  List<Map<String, dynamic>> _history = [];
  List<Map<String, dynamic>> _incidents = [];
  bool _incidentsAvailable = false;
  int _historyDays = 1;

  /// Stored alerts from the engine's history database, newest first.
  List<Map<String, dynamic>> get history => List.unmodifiable(_history);

  /// The same alerts grouped into incidents (one IP, quiet gap closes it), newest first.
  List<Map<String, dynamic>> get incidents => List.unmodifiable(_incidents);

  /// False with an older engine that sends no incident groups.
  bool get incidentsAvailable => _incidentsAvailable;

  /// Window the engine actually returned (free is capped at 1 day).
  int get historyDays => _historyDays;

  static List<Map<String, dynamic>> _maps(Object? raw) => raw is List
      ? raw.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList()
      : [];

  /// Stores a `gecmis` message from the engine. Also used by tests.
  void applyHistory(Map<dynamic, dynamic> data) {
    _historyDays = (data['gun'] as num?)?.toInt() ?? 1;
    _history = _maps(data['olaylar']);
    _incidentsAvailable = data['olay_gruplari'] is List;
    _incidents = _maps(data['olay_gruplari']);
    notifyListeners();
  }

  /// Asks the engine for the alerts of the last [days] days.
  void requestHistory(int days) {
    if (_socket != null && _isConnected) {
      _socket!.emit('gecmis_iste', {'gun': days});
    }
  }

  /// Pro: asks the engine for a CSV or PDF report; it is saved to Documents.
  void requestReport(int days, String format) {
    if (_socket != null && _isConnected) {
      _socket!.emit('rapor_olustur', {'gun': days, 'bicim': format});
    }
  }

  void _saveReport(Map<String, dynamic> data) {
    try {
      // Only a plain file name from the engine; never let it pick a directory
      final name = (data['dosya_adi']?.toString() ?? 'EduTrace-rapor')
          .replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');
      final home = Platform.environment['USERPROFILE'] ?? '.';
      final dir = Directory('$home\\Documents\\EduTrace');
      dir.createSync(recursive: true);
      final file = File('${dir.path}\\$name');
      file.writeAsBytesSync(base64Decode(data['icerik']?.toString() ?? ''), flush: true);
      _lastNotification = {'durum': 'basarili', 'mesaj': 'Rapor kaydedildi: ${file.path}'};
      Process.run('explorer.exe', ['/select,', file.path]);
    } catch (e) {
      _lastNotification = {'durum': 'hata', 'mesaj': 'Rapor kaydedilemedi: $e'};
    }
    notifyListeners();
  }

  Map<String, dynamic> _autoResponse = {};
  List<Map<String, dynamic>> _blockedIps = [];

  /// Pro auto-response switches and whitelist as stored by the engine.
  Map<String, dynamic> get autoResponse => Map.unmodifiable(_autoResponse);

  /// IPs EduTrace added to Windows Firewall, newest first.
  List<Map<String, dynamic>> get blockedIps => List.unmodifiable(_blockedIps);

  /// Pro: saves the auto-response switches and whitelist.
  void saveAutoResponse({
    required bool firewall,
    required bool terminate,
    required List<String> whitelist,
  }) {
    if (_socket != null && _isConnected) {
      _socket!.emit('oto_mudahale_ayarla', {
        'oto_firewall': firewall,
        'oto_sonlandir': terminate,
        'beyaz_liste': whitelist,
      });
    }
  }

  /// Asks the engine for the IPs it blocked.
  void requestBlockedIps() {
    if (_socket != null && _isConnected) {
      _socket!.emit('engellenenler_iste', {});
    }
  }

  /// Removes EduTrace's firewall rule for [ip].
  void unblockIp(String ip) {
    if (_socket != null && _isConnected) {
      _socket!.emit('engeli_kaldir', {'ip': ip});
    }
  }

  List<Map<String, dynamic>> _whitelist = [];
  bool _toastEnabled = true;
  bool _toastSupported = true;
  Map<String, dynamic>? _weeklySummary;
  Map<String, dynamic> _fileWatch = {};

  /// Addresses whose alerts the engine ignores: `girdi` (IP or CIDR), `zaman`, `not`.
  List<Map<String, dynamic>> get whitelist => List.unmodifiable(_whitelist);

  /// Whether the engine shows a Windows notification when it stops an attack.
  bool get toastEnabled => _toastEnabled;

  /// False when the engine runs where Windows notifications do not exist.
  bool get toastSupported => _toastSupported;

  /// The last 7 days as the engine counted them, or null until it answers.
  Map<String, dynamic>? get weeklySummary => _weeklySummary;

  /// Stores a `beyaz_liste` message from the engine. Also used by tests.
  void applyWhitelist(List<dynamic> data) {
    _whitelist = _maps(data);
    notifyListeners();
  }

  /// Stores a `bildirim_ayari` message from the engine. Also used by tests.
  void applyToastSetting(Map<dynamic, dynamic> data) {
    _toastEnabled = data['acik'] != false;
    _toastSupported = data['destekleniyor'] != false;
    notifyListeners();
  }

  /// Stores a `haftalik_ozet` message from the engine. Also used by tests.
  void applyWeeklySummary(Map<dynamic, dynamic> data) {
    _weeklySummary = Map<String, dynamic>.from(data);
    notifyListeners();
  }

  /// Asks the engine for the whitelist.
  void requestWhitelist() {
    if (_socket != null && _isConnected) {
      _socket!.emit('beyaz_liste_iste', {});
    }
  }

  /// Whitelists an IP or CIDR; the engine validates it and answers with the new list.
  void addToWhitelist(String ip, {String note = ''}) {
    if (_socket != null && _isConnected) {
      _socket!.emit('beyaz_liste_ekle', {'ip': ip, 'not': note});
    }
  }

  /// Takes [entry] off the whitelist, so its alerts show again.
  void removeFromWhitelist(String entry) {
    if (_socket != null && _isConnected) {
      _socket!.emit('beyaz_liste_cikar', {'ip': entry});
    }
  }

  /// Whether the user switched the file watcher on (it is off until they do).
  bool get fileWatchEnabled => _fileWatch['acik'] == true;

  /// False when the engine runs where the file watcher cannot (not Windows).
  bool get fileWatchSupported => _fileWatch['destekleniyor'] != false;

  /// Files the watcher has looked at since it started.
  int get fileWatchScanned => _count(_fileWatch['taranan']);

  /// Known-bad hashes the watcher compares against.
  int get fileWatchHashes => _count(_fileWatch['hash_sayisi']);

  /// A count from the engine; anything that is not a number counts as 0 instead of throwing.
  static int _count(Object? raw) => raw is num ? raw.toInt() : 0;

  /// Files whose hash is on the known-bad list: `ad`, `yol`, `sha256`, `tespit`, `kaynak`, `zaman`.
  List<Map<String, dynamic>> get fileAlerts => _maps(_fileWatch['uyarilar']);

  /// Files the user moved to quarantine: `kimlik`, `ad`, `yol`, `sha256`, `tespit`, `zaman`.
  List<Map<String, dynamic>> get quarantined => _maps(_fileWatch['karantina']);

  /// Whether the Pro extras (Defender results, process matching) are active.
  bool get fileWatchAdvanced => _fileWatch['gelismis'] == true;

  /// Windows Defender detections read from the event log: `tehdit`, `yol`, `siddet`, `islem_yapildi`, `zaman`.
  List<Map<String, dynamic>> get defenderDetections => _maps(_fileWatch['defender']);

  /// Running programs that are a flagged file: `ad`, `pid`, `yol`, `neden`, `uzak_adresler`.
  List<Map<String, dynamic>> get processMatches => _maps(_fileWatch['surecler']);

  /// Stores a `dosya_izleme` message from the engine. Also used by tests.
  void applyFileWatch(Map<dynamic, dynamic> data) {
    _fileWatch = Map<String, dynamic>.from(data);
    notifyListeners();
  }

  /// Asks the engine for the file watcher state.
  void requestFileWatch() {
    if (_socket != null && _isConnected) {
      _socket!.emit('dosya_izleme_iste', {});
    }
  }

  /// Switches the file watcher on or off; the user must have read what it does first.
  void setFileWatchEnabled(bool enabled) {
    if (_socket != null && _isConnected) {
      _socket!.emit('dosya_izleme_kaydet', {'acik': enabled});
    }
  }

  /// Asks the engine to move a flagged file to quarantine (it checks the hash again first).
  void quarantineFile(String path, String sha256) {
    if (_socket != null && _isConnected) {
      _socket!.emit('dosya_karantina_al', {'yol': path, 'sha256': sha256});
    }
  }

  /// Puts a quarantined file back where it was.
  void restoreQuarantined(String id) {
    if (_socket != null && _isConnected) {
      _socket!.emit('dosya_karantina_geri_al', {'kimlik': id});
    }
  }

  /// Asks the engine whether Windows notifications are on.
  void requestToastSetting() {
    if (_socket != null && _isConnected) {
      _socket!.emit('bildirim_ayari_iste', {});
    }
  }

  /// Turns the Windows notification for stopped attacks on or off.
  void setToastEnabled(bool enabled) {
    if (_socket != null && _isConnected) {
      _socket!.emit('bildirim_ayari_kaydet', {'acik': enabled});
    }
  }

  /// Shows a test Windows notification. Not the Pro Telegram / e-mail test.
  void sendToastTest() {
    if (_socket != null && _isConnected) {
      _socket!.emit('bildirim_dene', {});
    }
  }

  /// Asks the engine for the summary of the last 7 days.
  void requestWeeklySummary() {
    if (_socket != null && _isConnected) {
      _socket!.emit('haftalik_ozet_iste', {});
    }
  }

  Map<String, dynamic> _rules = {};

  /// Pro rule settings: `esikler` (effective), `varsayilan` and `kurallar`.
  Map<String, dynamic> get rules => Map.unmodifiable(_rules);

  /// Pro: saves tuned thresholds and custom port rules; the engine validates them.
  void saveRules(Map<String, int> thresholds, List<Map<String, dynamic>> rules) {
    if (_socket != null && _isConnected) {
      _socket!.emit('kurallar_ayarla', {'esikler': thresholds, 'kurallar': rules});
    }
  }

  /// Pro: sends a test message to every configured channel.
  void sendTestNotification() {
    if (_socket != null && _isConnected) {
      _socket!.emit('bildirim_test', {});
    }
  }

  /// Notifies backend engine about interface language preference.
  void emitLanguageChange(String langCode) {
    _lastLangCode = langCode;
    if (_socket != null && _isConnected) {
      _socket!.emit('dil_degistir', {'dil': langCode});
    }
  }

  /// Triggers a safe educational threat simulation on the backend.
  /// If the backend is offline or delayed, smoothly presents the local educational simulation.
  void startThreatSimulation({
    String tip = 'nmap_stealth',
    bool isPro = false,
    bool isEnglish = false,
  }) {
    if (_socket != null && _isConnected) {
      _socket!.emit('simulasyon_baslat', {'tip': tip});
    }

    final hadExistingReport = _latestThreatReport != null;

    // Fallback timer: if backend does not emit islem_sonucu within 1.2s, or immediately if offline:
    Timer(Duration(milliseconds: _isConnected ? 1200 : 500), () {
      if (_disposed) return;
      if (!hadExistingReport && _latestThreatReport != null) {
        // Backend answered in time!
        return;
      }

      const simIp = '203.0.113.42';
      final attackType = isEnglish
          ? 'Nmap Stealth Scan (SYN/FIN Probe)'
          : 'Gizli Ağ Taraması (Nmap Stealth Scan)';
      final description = isEnglish
          ? 'Security Simulation: Detected covert port probe from $simIp attempting to map open services.'
          : 'Güvenlik Simülasyonu: $simIp adresinden açık portları tespit etmeye çalışan gizli TCP bayrak kombinasyonları yakalandı.';
      final message = isEnglish
          ? (isPro
              ? '[PRO SHIELD] Autonomous active defense isolated $simIp and intercepted suspicious reconnaissance.'
              : 'Security threat intercepted ($simIp). Threat: $attackType.')
          : (isPro
              ? '[PRO KALKAN] Otonom savunma devreye girdi; $simIp adresi izole edildi ve saldırı engellendi.'
              : 'Dış kaynaklı saldırı engellendi ($simIp). Tehdit: $attackType.');

      final educationalReport = isEnglish
          ? '''EduTrace Autonomous Incident Report:

1. [Attack Diagnostics]: Detected '$attackType' pattern originating from $simIp targeting local ports.
2. [Potential Impact]: Covert reconnaissance scans attempt to discover unpatched services, vulnerable listeners, and open ports without completing the standard 3-way TCP handshake.
3. [Prevention Strategy]: Restrict unused inbound ports, configure stateful firewall rules to drop abnormal TCP flag combinations (SYN+FIN / NULL scans), and enforce rate limiting.'''
          : '''EduTrace Otonom Olay Raporu:

1. [Saldırı Teşhisi]: $simIp adresinden gelen '$attackType' kalıbı yakalandı. Saldırgan standart 3 yönlü el sıkışmayı (3-way handshake) tamamlamadan açık portları tespit etmeyi amaçlıyor.
2. [Olası Hasar]: Bu gizli taramalar log kayıtlarında iz bırakmadan sistemdeki zafiyetli servisleri haritalandırıp hedefli sızma girişimlerine zemin hazırlar.
3. [Gelecek Önlemi]: Kullanılmayan tüm portları güvenlik duvarında kapatın, anormal TCP bayrak kombinasyonlarını (SYN+FIN / NULL) otomatik düşüren kurallar uygulayın ve IDS/IPS aktif tutun.''';

      // Insert simulated traffic entry so radar & traffic table show the attacker
      final simEntry = TrafficEntry(ip: simIp, packetCount: 1420);
      final existing = _trafficByIp[simIp];
      _trafficByIp[simIp] = existing == null ? simEntry : existing.merge(simEntry);
      _totalPackets += 1420;

      final report = ThreatReport(
        message: message,
        status: 'basarili',
        attackType: attackType,
        description: description,
        educationalReport: educationalReport,
      );

      _latestThreatReport = report;
      _threatHistory.insert(0, report);
      if (_threatHistory.length > _maxThreatHistory) {
        _threatHistory.removeLast();
      }
      notifyListeners();
    });
  }

  bool _aiKeySet = false;

  /// Whether the engine holds a Gemini key. The panel never stores the key:
  /// the engine keeps it DPAPI-encrypted and only reports that one is set.
  bool get aiKeySet => _aiKeySet;

  /// Sends updated Gemini API key to the backend engine; "" removes it.
  void updateGeminiApiKey(String apiKey) {
    if (_socket != null && _isConnected) {
      _socket!.emit('gemini_key_guncelle', {'api_key': apiKey});
    }
  }

  /// Clears the latest threat report after it has been shown to the user.
  void clearLatestThreatReport() {
    _latestThreatReport = null;
  }

  @override
  void dispose() {
    _disposed = true;
    _retryTimer?.cancel();
    _engineProcess?.kill();
    _socket?.disconnect();
    _socket?.dispose();
    _socket = null;
    super.dispose();
  }
}

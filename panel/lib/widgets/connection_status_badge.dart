import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../services/language_service.dart';
import '../services/socket_service.dart';
import '../theme.dart';

/// Displays the current backend connection status in the header.
class ConnectionStatusBadge extends StatelessWidget {
  /// Creates a connection badge for the dashboard header.
  const ConnectionStatusBadge({super.key, required this.status, this.detail = ''});

  /// What to show: connecting, protected, or a specific problem.
  final ProtectionStatus status;

  /// Extra text for the tooltip, e.g. the error the engine reported.
  final String detail;

  @override
  Widget build(BuildContext context) {
    final lang = context.watch<LanguageService>();
    final color = switch (status) {
      ProtectionStatus.active => AppColors.success,
      ProtectionStatus.connecting => AppColors.warning,
      ProtectionStatus.degraded || ProtectionStatus.overloaded => AppColors.warning,
      ProtectionStatus.stalled || ProtectionStatus.npcapMissing => AppColors.danger,
    };
    final label = lang.text(switch (status) {
      ProtectionStatus.active => 'connected',
      ProtectionStatus.connecting => 'connecting',
      ProtectionStatus.degraded => 'status_degraded',
      ProtectionStatus.overloaded => 'status_overloaded',
      ProtectionStatus.stalled => 'status_stalled',
      ProtectionStatus.npcapMissing => 'status_npcap',
    });

    final badge = Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 8),
          Text(
            label,
            style: TextStyle(
              color: color,
              fontSize: 12,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
    return detail.isEmpty ? badge : Tooltip(message: detail, child: badge);
  }
}

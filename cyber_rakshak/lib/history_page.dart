import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'utils.dart';

class HistoryPage extends StatelessWidget {
  final bool showBackButton;
  final VoidCallback? onBack;
  const HistoryPage({super.key, this.showBackButton = true, this.onBack});

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final s = S.of(context);

    // Simulated data
    final List<Map<String, dynamic>> historyItems = [
      {
        'title': 'WhatsApp_v2.24.apk',
        'subtitle': s.fileScan,
        'time': '2 hours ago',
        'status': s.cleanScan,
        'isThreat': false,
        'icon': Icons.android_rounded,
        'color': const Color(0xFF4CAF50),
      },
      {
        'title': 'http://secure-login-bank.com',
        'subtitle': s.linkAnalysis,
        'time': 'Yesterday',
        'status': s.threatDetected,
        'isThreat': true,
        'icon': Icons.link_rounded,
        'color': const Color(0xFFF44336),
      },
      {
        'title': 'Free_Fire_Mod.apk',
        'subtitle': s.fileScan,
        'time': '3 days ago',
        'status': s.threatDetected,
        'isThreat': true,
        'icon': Icons.android_rounded,
        'color': const Color(0xFFF44336),
      },
    ];

    return Scaffold(
      extendBodyBehindAppBar: true,
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        elevation: 0,
        leading: showBackButton ? Padding(
          padding: const EdgeInsets.all(8.0),
          child: ResponsiveButton(
            onTap: () {
              if (onBack != null) {
                onBack!();
              } else if (Navigator.canPop(context)) {
                Navigator.pop(context);
              }
            },
            child: Container(
              decoration: BoxDecoration(
                color: isDark ? const Color(0xFF12151C).withOpacity(0.8) : Colors.white.withOpacity(0.8),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(Icons.arrow_back_ios_new_rounded, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 20),
            ),
          ),
        ) : null,
        title: Text(
          s.scanHistory,
          style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold),
        ),
        centerTitle: true,
        automaticallyImplyLeading: false,
        systemOverlayStyle: SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: isDark ? Brightness.light : Brightness.dark,
        ),
      ),
      body: Stack(
        children: [
          Positioned.fill(
            child: AppUtils.buildBackground(context),
          ),
          SafeArea(
            child: historyItems.isEmpty
                ? _buildEmptyState(s, isDark)
                : ListView.builder(
                    padding: const EdgeInsets.all(20),
                    physics: const BouncingScrollPhysics(),
                    itemCount: historyItems.length,
                    itemBuilder: (context, index) {
                      final item = historyItems[index];
                      return _buildHistoryCard(item, isDark);
                    },
                  ),
          ),
        ],
      ),
    );
  }

  Widget _buildEmptyState(S s, bool isDark) {
    return Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.history_rounded, size: 80, color: Colors.grey.withOpacity(0.3)),
          const SizedBox(height: 20),
          Text(s.noHistory, style: const TextStyle(color: Colors.grey, fontSize: 16)),
        ],
      ),
    );
  }

  Widget _buildHistoryCard(Map<String, dynamic> item, bool isDark) {
    return Container(
      margin: const EdgeInsets.only(bottom: 16),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        boxShadow: [
          BoxShadow(color: Colors.black.withOpacity(0.04), blurRadius: 10, offset: const Offset(0, 4)),
        ],
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: item['color'].withOpacity(0.1),
              borderRadius: BorderRadius.circular(16),
            ),
            child: Icon(item['icon'], color: item['color'], size: 28),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  item['title'],
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.bold,
                    color: isDark ? Colors.white : const Color(0xFF081B3A),
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                const SizedBox(height: 4),
                Text(
                  item['subtitle'],
                  style: const TextStyle(fontSize: 11, color: Colors.grey),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Icon(
                      item['isThreat'] ? Icons.warning_rounded : Icons.check_circle_rounded,
                      size: 14,
                      color: item['color'],
                    ),
                    const SizedBox(width: 4),
                    Text(
                      item['status'],
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: item['color'],
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Text(
                item['time'],
                style: const TextStyle(fontSize: 10, color: Colors.grey),
              ),
              const SizedBox(height: 10),
              const Icon(Icons.chevron_right_rounded, color: Colors.grey, size: 20),
            ],
          ),
        ],
      ),
    );
  }
}

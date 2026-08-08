import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';
import 'localization.dart';
import 'utils.dart';
import 'cyber_feed_service.dart';

class NotificationScreen extends StatefulWidget {
  const NotificationScreen({super.key});

  @override
  State<NotificationScreen> createState() => _NotificationScreenState();
}

class _NotificationScreenState extends State<NotificationScreen> {
  bool _cleared = false;
  final CyberFeedService _feedService = CyberFeedService();
  late Future<List<CyberAdvisory>> _feedFuture;

  @override
  void initState() {
    super.initState();
    _feedFuture = _feedService.fetchAdvisories();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final s = S.of(context);

    return Scaffold(
      extendBodyBehindAppBar: true,
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        elevation: 0,
        leading: Padding(
          padding: const EdgeInsets.all(8.0),
          child: Container(
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.8) : Colors.white.withValues(alpha: 0.8),
              borderRadius: BorderRadius.circular(12),
            ),
            child: IconButton(
              icon: Icon(Icons.arrow_back_ios_new_rounded, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 20),
              onPressed: () => Navigator.pop(context),
            ),
          ),
        ),
        title: Text(
          s.notifications,
          style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold),
        ),
        centerTitle: true,
        systemOverlayStyle: SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: isDark ? Brightness.light : Brightness.dark,
        ),
        actions: [
          if (!_cleared)
            IconButton(
              onPressed: () => setState(() => _cleared = true),
              icon: Icon(Icons.delete_sweep_outlined, color: Colors.redAccent.withValues(alpha: 0.8)),
            ),
          const SizedBox(width: 10),
        ],
      ),
      body: Stack(
        children: [
          Positioned.fill(
            child: AppUtils.buildBackground(context),
          ),
          
          SafeArea(
            child: _cleared 
              ? _buildEmptyState(isDark, s)
              : RefreshIndicator(
                  onRefresh: () async {
                    setState(() {
                      _feedFuture = _feedService.fetchAdvisories();
                    });
                  },
                  child: FutureBuilder<List<CyberAdvisory>>(
                    future: _feedFuture,
                    builder: (context, snapshot) {
                      final advisories = snapshot.data ?? [];
                      final isLoading = snapshot.connectionState == ConnectionState.waiting;

                      return ListView.builder(
                        padding: const EdgeInsets.all(24),
                        itemCount: advisories.length + 4 + (isLoading ? 1 : 0), 
                        itemBuilder: (context, index) {
                          // First show hardcoded alerts (system alerts)
                          if (index == 0) {
                            return _buildNotificationTile(
                              s.criticalAlert,
                              s.unauthLogin,
                              "2 ${s.minsAgo}",
                              Icons.report_problem_rounded,
                              const Color(0xFFF44336),
                              isDark,
                            );
                          } else if (index == 1) {
                            return _buildNotificationTile(
                              s.scanCompleted,
                              s.scanSuccess,
                              "1 ${s.hoursAgo}",
                              Icons.check_circle_rounded,
                              const Color(0xFF4CAF50),
                              isDark,
                            );
                          } else if (index == 2) {
                            return _buildNotificationTile(
                              s.securityUpdate,
                              s.virusDefUpdated,
                              "5 ${s.hoursAgo}",
                              Icons.system_update_rounded,
                              const Color(0xFF3FA9F5),
                              isDark,
                            );
                          } else if (index == 3) {
                            return _buildNotificationTile(
                              s.reminder,
                              s.reminderScan,
                              s.yesterday,
                              Icons.info_rounded,
                              const Color(0xFFFF9933),
                              isDark,
                            );
                          }

                          if (isLoading && index == 4) {
                            return const Center(
                              child: Padding(
                                padding: EdgeInsets.all(16.0),
                                child: CircularProgressIndicator(),
                              ),
                            );
                          }

                          // Then show Dynamic CERT-In Feed items
                          final advisoryIndex = isLoading ? index - 5 : index - 4;
                          if (advisoryIndex >= 0 && advisoryIndex < advisories.length) {
                            final advisory = advisories[advisoryIndex];
                            return _buildAdvisoryTile(advisory, isDark);
                          }
                          
                          if (!isLoading && advisories.isEmpty && index == 4) {
                            return Padding(
                              padding: const EdgeInsets.symmetric(vertical: 20),
                              child: Center(
                                child: Text(
                                  "No government advisories at this time.",
                                  style: TextStyle(color: Colors.grey[500], fontSize: 13),
                                ),
                              ),
                            );
                          }
                          
                          return const SizedBox.shrink();
                        },
                      );
                    },
                  ),
                ),
          ),
        ],
      ),
    );
  }

  Widget _buildAdvisoryTile(CyberAdvisory advisory, bool isDark) {
    return GestureDetector(
      onTap: () => _launchURL(advisory.link),
      child: Container(
        margin: const EdgeInsets.only(bottom: 16),
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: isDark ? const Color(0xFF12151C) : Colors.white,
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: Colors.blueAccent.withValues(alpha: 0.2), width: 1),
          boxShadow: [
            BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 10, offset: const Offset(0, 4)),
          ],
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  decoration: BoxDecoration(
                    color: Colors.blueAccent.withValues(alpha: 0.1),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: const Text(
                    "GOVT ADVISORY",
                    style: TextStyle(color: Colors.blueAccent, fontSize: 10, fontWeight: FontWeight.bold),
                  ),
                ),
                const Spacer(),
                const Text("CERT-In", style: TextStyle(color: Colors.grey, fontSize: 10, fontWeight: FontWeight.bold)),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              advisory.title,
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.bold,
                color: isDark ? Colors.white : const Color(0xFF081B3A),
              ),
            ),
            const SizedBox(height: 8),
            Text(
              advisory.description,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 12,
                color: isDark ? Colors.white70 : Colors.grey[600],
                height: 1.4,
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Icon(Icons.calendar_today_outlined, size: 12, color: Colors.grey[400]),
                const SizedBox(width: 4),
                Text(
                  advisory.date.split(' ').take(4).join(' '),
                  style: TextStyle(fontSize: 10, color: Colors.grey[400]),
                ),
                const Spacer(),
                const Text("Read More →", style: TextStyle(color: Colors.blueAccent, fontSize: 11, fontWeight: FontWeight.bold)),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _launchURL(String url) async {
    final Uri uri = Uri.parse(url);
    if (!await launchUrl(uri, mode: LaunchMode.externalApplication)) {
      throw Exception('Could not launch $url');
    }
  }

  Widget _buildEmptyState(bool isDark, S s) {
    return Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.notifications_off_rounded, size: 80, color: Colors.grey.withValues(alpha: 0.3)),
          const SizedBox(height: 20),
          Text(s.noNotifications, style: const TextStyle(color: Colors.grey, fontSize: 16)),
        ],
      ),
    );
  }

  Widget _buildNotificationTile(String title, String body, String time, IconData icon, Color color, bool isDark) {
    return Container(
      margin: const EdgeInsets.only(bottom: 16),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 10, offset: const Offset(0, 4)),
        ],
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: color.withValues(alpha: 0.1),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: color, size: 24),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text(
                      title,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.bold,
                        color: isDark ? Colors.white : const Color(0xFF081B3A),
                      ),
                    ),
                    Text(
                      time,
                      style: const TextStyle(fontSize: 10, color: Colors.grey),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  body,
                  style: TextStyle(
                    fontSize: 13,
                    color: isDark ? Colors.white70 : const Color(0xFF757575),
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

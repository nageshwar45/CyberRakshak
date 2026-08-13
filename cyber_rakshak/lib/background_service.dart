import 'package:workmanager/workmanager.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'cyber_feed_service.dart';

@pragma('vm:entry-point')
void callbackDispatcher() {
  Workmanager().executeTask((task, inputData) async {
    final prefs = await SharedPreferences.getInstance();
    final isEnabled = prefs.getBool('notifications_enabled') ?? true;
    if (!isEnabled) {
      return Future.value(true);
    }

    // 1. Initialize notifications for the background process
    final flutterLocalNotificationsPlugin = FlutterLocalNotificationsPlugin();
    const initializationSettingsAndroid = AndroidInitializationSettings('@mipmap/ic_launcher');
    const initializationSettings = InitializationSettings(android: initializationSettingsAndroid);
    await flutterLocalNotificationsPlugin.initialize(initializationSettings);

    final service = CyberFeedService();
    final advisories = await service.fetchAdvisories();

    if (advisories.isNotEmpty) {
      final latest = advisories.first;
      final prefs = await SharedPreferences.getInstance();
      final lastGuid = prefs.getString('last_notified_guid');

      if (latest.guid != lastGuid) {
        // New Advisory Found!
        await _showNotification(latest, flutterLocalNotificationsPlugin);
        await prefs.setString('last_notified_guid', latest.guid);
      }
    }
    return Future.value(true);
  });
}

Future<void> _showNotification(CyberAdvisory advisory, FlutterLocalNotificationsPlugin plugin) async {
  const AndroidNotificationDetails androidPlatformChannelSpecifics =
      AndroidNotificationDetails(
    'cyber_alerts_channel',
    'Cyber Security Alerts',
    channelDescription: 'Real-time government cyber security updates',
    importance: Importance.max,
    priority: Priority.high,
    ticker: 'ticker',
    showWhen: true,
  );
  
  const NotificationDetails platformChannelSpecifics =
      NotificationDetails(android: androidPlatformChannelSpecifics);

  await plugin.show(
    advisory.guid.hashCode,
    '🚨 Govt Cyber Advisory',
    advisory.title,
    platformChannelSpecifics,
    payload: advisory.link,
  );
}

class BackgroundService {
  static Future<void> init() async {
    await Workmanager().initialize(callbackDispatcher, isInDebugMode: false);
    
    // Register periodic task
    await Workmanager().registerPeriodicTask(
      "cyber-fetch-task",
      "fetchCyberUpdates",
      frequency: const Duration(hours: 2),
      constraints: Constraints(
        networkType: NetworkType.connected,
      ),
    );
  }
}

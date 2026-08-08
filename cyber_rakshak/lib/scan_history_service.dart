import 'dart:convert';
import 'package:shared_preferences/shared_preferences.dart';
import 'api_service.dart';

/// Persistent scan history service using SharedPreferences.
/// Stores real scan results locally so HistoryPage and HomeScreen
/// can display actual data.
class ScanHistoryService {
  static const String _historyKey = 'scan_history';
  static const String _statsKey = 'scan_stats';
  static const int _maxHistoryItems = 100;

  /// Save a completed scan result to persistent history.
  static Future<void> saveScanResult(ScanResult result) async {
    final prefs = await SharedPreferences.getInstance();

    // Load existing history
    final List<ScanResult> history = await getHistory();

    // Add new result at the beginning
    history.insert(0, result);

    // Trim to max size
    if (history.length > _maxHistoryItems) {
      history.removeRange(_maxHistoryItems, history.length);
    }

    // Serialize and save
    final jsonList = history.map((r) => jsonEncode(r.toJson())).toList();
    await prefs.setStringList(_historyKey, jsonList);

    // Update aggregate stats
    await _updateStats(prefs, result);
  }

  /// Save a phishing check result to history.
  static Future<void> savePhishingResult(String url, PhishingResult result) async {
    final scanResult = ScanResult(
      filename: url,
      staticScore: result.phishingScore.toDouble(),
      dynamicScore: 0,
      permissions: result.flags,
      llmAnalysis: result.verdict,
    );

    // Store with a special marker in the blueprint
    final modifiedResult = ScanResult(
      filename: url,
      staticScore: result.phishingScore.toDouble(),
      dynamicScore: 0,
      permissions: result.flags,
      llmAnalysis: result.verdict,
      appBlueprint: {'scan_type': 'phishing', 'safe': result.isSafe},
      scannedAt: scanResult.scannedAt,
    );

    await saveScanResult(modifiedResult);
  }

  /// Get all scan history items.
  static Future<List<ScanResult>> getHistory() async {
    final prefs = await SharedPreferences.getInstance();
    final jsonList = prefs.getStringList(_historyKey) ?? [];

    return jsonList.map((jsonStr) {
      try {
        return ScanResult.fromJson(jsonDecode(jsonStr));
      } catch (_) {
        return null;
      }
    }).whereType<ScanResult>().toList();
  }

  /// Get aggregate scan statistics for the home screen.
  static Future<Map<String, int>> getStats() async {
    final prefs = await SharedPreferences.getInstance();
    final statsStr = prefs.getString(_statsKey);
    if (statsStr == null) {
      return {'total_scans': 0, 'threats_found': 0, 'safe_apps': 0};
    }
    return Map<String, int>.from(jsonDecode(statsStr));
  }

  /// Clear all scan history.
  static Future<void> clearHistory() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_historyKey);
    await prefs.remove(_statsKey);
  }

  /// Update aggregate statistics after a new scan.
  static Future<void> _updateStats(SharedPreferences prefs, ScanResult result) async {
    final stats = await getStats();

    stats['total_scans'] = (stats['total_scans'] ?? 0) + 1;

    if (result.isThreat) {
      stats['threats_found'] = (stats['threats_found'] ?? 0) + 1;
    } else {
      stats['safe_apps'] = (stats['safe_apps'] ?? 0) + 1;
    }

    await prefs.setString(_statsKey, jsonEncode(stats));
  }

  /// Get a formatted time-ago string.
  static String timeAgo(DateTime dateTime) {
    final now = DateTime.now();
    final diff = now.difference(dateTime);

    if (diff.inMinutes < 1) return 'Just now';
    if (diff.inMinutes < 60) return '${diff.inMinutes} min ago';
    if (diff.inHours < 24) return '${diff.inHours} hours ago';
    if (diff.inDays < 7) return '${diff.inDays} days ago';
    if (diff.inDays < 30) return '${diff.inDays ~/ 7} weeks ago';
    return '${diff.inDays ~/ 30} months ago';
  }
}

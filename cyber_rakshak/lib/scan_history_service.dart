import 'dart:convert';
import 'package:shared_preferences/shared_preferences.dart';
import 'api_service.dart';

import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_firestore/cloud_firestore.dart';

/// Persistent scan history service using Firebase.
/// Stores scan results locally in Firestore for the current user.
/// Maintains global scan stats.
class ScanHistoryService {
  /// Save a completed scan result to Firebase.
  static Future<void> saveScanResult(ScanResult result) async {
    try {
      final user = FirebaseAuth.instance.currentUser;
      if (user != null) {
        // Save user-specific history
        await FirebaseFirestore.instance
            .collection('users')
            .doc(user.uid)
            .collection('scan_history')
            .add(result.toJson());
            
        // Update global statistics
        await _updateGlobalStats(result);
      }
    } catch (e) {
      print('Error saving scan result to Firebase: $e');
    }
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

  /// Get all scan history items for the current user.
  static Future<List<ScanResult>> getHistory() async {
    try {
      final user = FirebaseAuth.instance.currentUser;
      if (user != null) {
        final querySnapshot = await FirebaseFirestore.instance
            .collection('users')
            .doc(user.uid)
            .collection('scan_history')
            .orderBy('scanned_at', descending: true)
            .limit(100)
            .get();

        return querySnapshot.docs.map((doc) {
          try {
            return ScanResult.fromJson(doc.data());
          } catch (_) {
            return null;
          }
        }).whereType<ScanResult>().toList();
      }
    } catch (e) {
      print('Error getting history from Firebase: $e');
    }
    return [];
  }

  /// Get aggregate scan statistics for the home screen (Global Stats).
  static Future<Map<String, int>> getStats() async {
    try {
      final doc = await FirebaseFirestore.instance
          .collection('app_data')
          .doc('global_stats')
          .get();

      if (doc.exists) {
        final data = doc.data()!;
        return {
          'total_scans': data['total_scans'] ?? 0,
          'threats_found': data['threats_found'] ?? 0,
          'safe_apps': data['safe_apps'] ?? 0,
        };
      }
    } catch (e) {
      print('Error getting global stats from Firebase: $e');
    }
    return {'total_scans': 0, 'threats_found': 0, 'safe_apps': 0};
  }

  /// Clear all scan history for the current user.
  static Future<void> clearHistory() async {
    try {
      final user = FirebaseAuth.instance.currentUser;
      if (user != null) {
        final batch = FirebaseFirestore.instance.batch();
        final querySnapshot = await FirebaseFirestore.instance
            .collection('users')
            .doc(user.uid)
            .collection('scan_history')
            .get();

        for (var doc in querySnapshot.docs) {
          batch.delete(doc.reference);
        }
        await batch.commit();
      }
    } catch (e) {
      print('Error clearing history from Firebase: $e');
    }
  }

  /// Update aggregate statistics globally after a new scan.
  static Future<void> _updateGlobalStats(ScanResult result) async {
    try {
      final docRef = FirebaseFirestore.instance.collection('app_data').doc('global_stats');
      
      final incrementScans = FieldValue.increment(1);
      final incrementThreats = result.isThreat ? FieldValue.increment(1) : FieldValue.increment(0);
      final incrementSafe = result.isThreat ? FieldValue.increment(0) : FieldValue.increment(1);
      
      await docRef.set({
        'total_scans': incrementScans,
        'threats_found': incrementThreats,
        'safe_apps': incrementSafe,
      }, SetOptions(merge: true));
    } catch (e) {
      print('Error updating global stats: $e');
    }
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

import 'dart:io';
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'api_service.dart';

// ─────────────────────────────────────────────────────────
// APK Hash Vault Service
// SHA-256 fingerprinting + Firestore global cache
// ─────────────────────────────────────────────────────────

/// The result of a vault lookup.
class VaultEntry {
  final String sha256;
  final String filename;
  final String packageName;
  final int fileSizeBytes;

  // Scan results
  final double staticScore;
  final double dynamicScore;
  final List<String> permissions;
  final String llmAnalysis;
  final String llmPrompt;
  final Map<String, dynamic> appBlueprint;
  final Map<String, dynamic> timings;
  final bool isThreat;
  final String threatLevel;

  // Community intelligence
  final int scanCount;
  final DateTime firstScannedAt;
  final DateTime lastScannedAt;
  final int scanVersion;
  final String engineVersion;

  VaultEntry({
    required this.sha256,
    required this.filename,
    this.packageName = '',
    this.fileSizeBytes = 0,
    this.staticScore = 0,
    this.dynamicScore = 0,
    this.permissions = const [],
    this.llmAnalysis = '',
    this.llmPrompt = '',
    this.appBlueprint = const {},
    this.timings = const {},
    this.isThreat = false,
    this.threatLevel = 'LOW',
    this.scanCount = 1,
    DateTime? firstScannedAt,
    DateTime? lastScannedAt,
    this.scanVersion = 1,
    this.engineVersion = '2.1.0',
  })  : firstScannedAt = firstScannedAt ?? DateTime.now(),
        lastScannedAt = lastScannedAt ?? DateTime.now();

  /// Convert Firestore document to VaultEntry.
  factory VaultEntry.fromFirestore(Map<String, dynamic> data) {
    return VaultEntry(
      sha256: data['sha256'] ?? '',
      filename: data['filename'] ?? '',
      packageName: data['package_name'] ?? '',
      fileSizeBytes: data['file_size_bytes'] ?? 0,
      staticScore: (data['static_score'] ?? 0).toDouble(),
      dynamicScore: (data['dynamic_score'] ?? 0).toDouble(),
      permissions: List<String>.from(data['permissions'] ?? []),
      llmAnalysis: data['llm_analysis'] ?? '',
      llmPrompt: data['llm_prompt'] ?? '',
      appBlueprint: Map<String, dynamic>.from(data['app_blueprint'] ?? {}),
      timings: Map<String, dynamic>.from(data['timings'] ?? {}),
      isThreat: data['is_threat'] ?? false,
      threatLevel: data['threat_level'] ?? 'LOW',
      scanCount: data['scan_count'] ?? 1,
      firstScannedAt: data['first_scanned_at'] != null
          ? (data['first_scanned_at'] as Timestamp).toDate()
          : DateTime.now(),
      lastScannedAt: data['last_scanned_at'] != null
          ? (data['last_scanned_at'] as Timestamp).toDate()
          : DateTime.now(),
      scanVersion: data['scan_version'] ?? 1,
      engineVersion: data['engine_version'] ?? '2.1.0',
    );
  }

  /// Convert to a ScanResult for display in the existing UI.
  ScanResult toScanResult() {
    return ScanResult(
      filename: filename,
      staticScore: staticScore,
      dynamicScore: dynamicScore,
      permissions: permissions,
      llmAnalysis: llmAnalysis,
      llmPrompt: llmPrompt,
      appBlueprint: appBlueprint,
      timings: timings,
      apkHash: sha256,
    );
  }
}

/// Core service for APK hash computation and Firestore vault operations.
class HashService {
  static const String _vaultCollection = 'apk_vault';
  static const String _engineVersion = '2.1.0';

  // ─────────────────────────────────────────────────
  // SHA-256 HASH COMPUTATION
  // ─────────────────────────────────────────────────

  /// Compute SHA-256 hash of an APK file.
  /// Reads the file in chunks for memory efficiency on large APKs.
  static Future<String> computeHash(String filePath) async {
    final file = File(filePath);
    Digest? result;
    final sink = ChunkedConversionSink<Digest>.withCallback((digests) {
      result = digests.single;
    });
    final input = sha256.startChunkedConversion(sink);

    final stream = file.openRead();
    await for (final chunk in stream) {
      input.add(chunk);
    }
    input.close();

    return result.toString();
  }

  // ─────────────────────────────────────────────────
  // VAULT LOOKUP
  // ─────────────────────────────────────────────────

  /// Check if an APK with this hash exists in the global vault.
  /// Returns the VaultEntry if found, null if not.
  static Future<VaultEntry?> lookupHash(String sha256Hash) async {
    try {
      final doc = await FirebaseFirestore.instance
          .collection(_vaultCollection)
          .doc(sha256Hash)
          .get();

      if (doc.exists && doc.data() != null) {
        return VaultEntry.fromFirestore(doc.data()!);
      }
    } catch (e) {
      print('[HashVault] Lookup error: $e');
    }
    return null;
  }

  // ─────────────────────────────────────────────────
  // VAULT WRITE (after scan completes)
  // ─────────────────────────────────────────────────

  /// Save scan results to the global vault.
  /// If the hash already exists, updates with fresh results and increments scan_count.
  static Future<void> saveToVault({
    required String sha256Hash,
    required ScanResult result,
    int? fileSizeBytes,
  }) async {
    try {
      final user = FirebaseAuth.instance.currentUser;
      final uid = user?.uid ?? 'anonymous';
      final docRef = FirebaseFirestore.instance
          .collection(_vaultCollection)
          .doc(sha256Hash);

      final existingDoc = await docRef.get();

      if (existingDoc.exists) {
        // Update existing entry with fresh scan data
        await docRef.update({
          'static_score': result.staticScore,
          'dynamic_score': result.dynamicScore,
          'permissions': result.permissions,
          'llm_analysis': result.llmAnalysis,
          'llm_prompt': result.llmPrompt,
          'app_blueprint': result.appBlueprint,
          'timings': result.timings,
          'is_threat': result.isThreat,
          'threat_level': result.threatLevel,
          'last_scanned_at': FieldValue.serverTimestamp(),
          'last_scanned_by': uid,
          'scan_count': FieldValue.increment(1),
          'scan_version': FieldValue.increment(1),
          'engine_version': _engineVersion,
        });
      } else {
        // Create new vault entry
        final packageName = result.appBlueprint['package_name'] ?? '';
        await docRef.set({
          'sha256': sha256Hash,
          'filename': result.filename,
          'package_name': packageName,
          'file_size_bytes': fileSizeBytes ?? 0,
          'static_score': result.staticScore,
          'dynamic_score': result.dynamicScore,
          'permissions': result.permissions,
          'llm_analysis': result.llmAnalysis,
          'llm_prompt': result.llmPrompt,
          'app_blueprint': result.appBlueprint,
          'timings': result.timings,
          'is_threat': result.isThreat,
          'threat_level': result.threatLevel,
          'scan_count': 1,
          'first_scanned_at': FieldValue.serverTimestamp(),
          'last_scanned_at': FieldValue.serverTimestamp(),
          'first_scanned_by': uid,
          'last_scanned_by': uid,
          'scan_version': 1,
          'engine_version': _engineVersion,
        });
      }

      // Update global vault stats
      await _updateVaultStats();
    } catch (e) {
      print('[HashVault] Save error: $e');
    }
  }

  /// Record a vault hit (user viewed cached results without re-scanning).
  static Future<void> recordVaultHit(String sha256Hash) async {
    try {
      final user = FirebaseAuth.instance.currentUser;
      final uid = user?.uid ?? 'anonymous';

      await FirebaseFirestore.instance
          .collection(_vaultCollection)
          .doc(sha256Hash)
          .update({
        'scan_count': FieldValue.increment(1),
        'last_scanned_at': FieldValue.serverTimestamp(),
        'last_scanned_by': uid,
      });

      // Update vault hit stats
      await FirebaseFirestore.instance
          .collection('app_data')
          .doc('global_stats')
          .set({
        'vault_hits': FieldValue.increment(1),
      }, SetOptions(merge: true));
    } catch (e) {
      print('[HashVault] Hit record error: $e');
    }
  }

  // ─────────────────────────────────────────────────
  // VAULT STATS
  // ─────────────────────────────────────────────────

  /// Get global vault statistics for the home screen.
  static Future<Map<String, int>> getVaultStats() async {
    try {
      final doc = await FirebaseFirestore.instance
          .collection('app_data')
          .doc('global_stats')
          .get();

      if (doc.exists) {
        final data = doc.data()!;
        return {
          'vault_entries': data['vault_entries'] ?? 0,
          'vault_hits': data['vault_hits'] ?? 0,
        };
      }
    } catch (e) {
      print('[HashVault] Stats error: $e');
    }
    return {'vault_entries': 0, 'vault_hits': 0};
  }

  /// Update global vault statistics.
  static Future<void> _updateVaultStats() async {
    try {
      // Count total vault entries
      final snapshot = await FirebaseFirestore.instance
          .collection(_vaultCollection)
          .count()
          .get();
      
      final count = snapshot.count ?? 0;

      await FirebaseFirestore.instance
          .collection('app_data')
          .doc('global_stats')
          .set({
        'vault_entries': count,
      }, SetOptions(merge: true));
    } catch (e) {
      print('[HashVault] Stats update error: $e');
    }
  }

  // ─────────────────────────────────────────────────
  // UTILITY: Format file size
  // ─────────────────────────────────────────────────

  /// Format bytes to human-readable size.
  static String formatFileSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    if (bytes < 1024 * 1024 * 1024) return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(1)} GB';
  }

  /// Format a truncated SHA-256 for display (e.g., "a1b2c3...f7e8").
  static String formatHash(String hash) {
    if (hash.length <= 12) return hash;
    return '${hash.substring(0, 6)}...${hash.substring(hash.length - 4)}';
  }
}

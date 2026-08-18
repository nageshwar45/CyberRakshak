/// Centralized API configuration for CyberRakshak.
///
/// Change [baseUrl] when switching between environments:
/// - Android Emulator: `http://10.0.2.2:5000` (maps to host localhost)
/// - Physical device:  `http://<YOUR_PC_IP>:5000` (e.g. `192.168.1.5`)
/// - GCP Cloud Run:    `https://cyberrakshak-<id>.run.app`
class ApiConfig {
  // ──────────────────────────────────────────────
  // CHANGE THIS to your deployed URL for production
  // ──────────────────────────────────────────────
  static const String baseUrl =
      'http://10.109.185.52:5000';

  // Endpoints
  static String get scanEndpoint => '$baseUrl/api/scan';
  static String get scanStreamEndpoint => '$baseUrl/api/scan-stream';
  static String get scanQuickEndpoint => '$baseUrl/api/scan-quick';
  static String get scanQuickStreamEndpoint => '$baseUrl/api/scan-quick-stream';
  static String get labAnalyzeEndpoint => '$baseUrl/api/lab-analyze';
  static String get labChatEndpoint => '$baseUrl/api/lab-chat';
  static String get generalChatEndpoint => '$baseUrl/api/general-chat';
  static String get phishingEndpoint => '$baseUrl/api/phishing-check';
  static String get phishingStreamEndpoint => '$baseUrl/api/phishing-stream';
  static String get queueStatusEndpoint => '$baseUrl/api/queue-status';
  static String get queueCancelEndpoint => '$baseUrl/api/queue-cancel';
  static String get healthEndpoint => '$baseUrl/api/health';

  // Timeouts
  static const Duration connectTimeout = Duration(seconds: 15);
  static const Duration scanTimeout = Duration(minutes: 30);
  static const Duration phishingTimeout = Duration(seconds: 60);
  static const Duration phishingStreamTimeout = Duration(minutes: 5);

  // Max APK size (must match backend MAX_CONTENT_LENGTH)
  static const int maxApkSizeBytes = 300 * 1024 * 1024; // 300 MB
}

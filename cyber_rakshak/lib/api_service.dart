import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'api_config.dart';

// ─────────────────────────────────────────────────────────
// Data models for scan results
// ─────────────────────────────────────────────────────────

/// Holds the complete result of an APK scan (from /api/scan or assembled from SSE).
class ScanResult {
  final String filename;
  final double staticScore;
  final double dynamicScore;
  final List<String> permissions;
  final String llmAnalysis;
  final String llmPrompt;
  final Map<String, dynamic> appBlueprint;
  final Map<String, dynamic> timings;
  final DateTime scannedAt;
  final String? apkHash;

  ScanResult({
    required this.filename,
    required this.staticScore,
    required this.dynamicScore,
    required this.permissions,
    this.llmAnalysis = '',
    this.llmPrompt = '',
    this.appBlueprint = const {},
    this.timings = const {},
    this.apkHash,
    DateTime? scannedAt,
  }) : scannedAt = scannedAt ?? DateTime.now();

  String get threatLevel {
    final maxScore = staticScore > dynamicScore ? staticScore : dynamicScore;
    if (maxScore >= 75) return 'CRITICAL';
    if (maxScore >= 50) return 'HIGH';
    if (maxScore >= 25) return 'MEDIUM';
    return 'LOW';
  }

  ScanResult copyWith({
    String? filename,
    double? staticScore,
    double? dynamicScore,
    List<String>? permissions,
    String? llmAnalysis,
    String? llmPrompt,
    Map<String, dynamic>? appBlueprint,
    Map<String, dynamic>? timings,
    DateTime? scannedAt,
    String? apkHash,
  }) {
    return ScanResult(
      filename: filename ?? this.filename,
      staticScore: staticScore ?? this.staticScore,
      dynamicScore: dynamicScore ?? this.dynamicScore,
      permissions: permissions ?? this.permissions,
      llmAnalysis: llmAnalysis ?? this.llmAnalysis,
      llmPrompt: llmPrompt ?? this.llmPrompt,
      appBlueprint: appBlueprint ?? this.appBlueprint,
      timings: timings ?? this.timings,
      scannedAt: scannedAt ?? this.scannedAt,
      apkHash: apkHash ?? this.apkHash,
    );
  }

  bool get isThreat => staticScore >= 50 || dynamicScore >= 50;

  Map<String, dynamic> toJson() => {
    'filename': filename,
    'static_score': staticScore,
    'dynamic_score': dynamicScore,
    'permissions': permissions,
    'llm_analysis': llmAnalysis,
    'llm_prompt': llmPrompt,
    'app_blueprint': appBlueprint,
    'timings': timings,
    'apk_hash': apkHash,
    'scanned_at': scannedAt.toIso8601String(),
  };

  factory ScanResult.fromJson(Map<String, dynamic> json) => ScanResult(
    filename: json['filename'] ?? '',
    staticScore: (json['static_score'] ?? 0).toDouble(),
    dynamicScore: (json['dynamic_score'] ?? 0).toDouble(),
    permissions: List<String>.from(json['permissions'] ?? []),
    llmAnalysis: json['llm_analysis'] ?? json['llm_summary'] ?? '',
    llmPrompt: json['llm_prompt'] ?? '',
    appBlueprint: Map<String, dynamic>.from(json['app_blueprint'] ?? {}),
    timings: Map<String, dynamic>.from(json['timings'] ?? {}),
    apkHash: json['apk_hash'],
    scannedAt: json['scanned_at'] != null
        ? DateTime.tryParse(json['scanned_at']) ?? DateTime.now()
        : DateTime.now(),
  );
}

/// Result of a phishing URL analysis (7-Layer Phishing Fortress).
class PhishingResult {
  final bool isSafe;
  final String sslStatus;
  final String domainAge;
  final String blacklistStatus;
  final int phishingScore;
  final String verdict;
  final List<String> flags;
  final Map<String, dynamic> layerScores;
  final Map<String, dynamic> layerResults;
  final Map<String, dynamic> timings;
  final String? llmVerdict;
  final Map<String, dynamic>? threatProfile;
  final String creationDate;
  final String expiryDate;
  final String registrarName;
  final String registrantName;
  final String ipAddress;
  final String certAge;

  PhishingResult({
    required this.isSafe,
    this.sslStatus = 'Unknown',
    this.domainAge = 'Unknown',
    this.blacklistStatus = 'Not Found',
    this.phishingScore = 0,
    this.verdict = '',
    this.flags = const [],
    this.layerScores = const {},
    this.layerResults = const {},
    this.timings = const {},
    this.llmVerdict,
    this.threatProfile,
    this.creationDate = 'Unknown',
    this.expiryDate = 'Unknown',
    this.registrarName = 'Unknown',
    this.registrantName = 'Unknown',
    this.ipAddress = 'Unknown',
    this.certAge = 'Unknown',
  });

  factory PhishingResult.fromJson(Map<String, dynamic> json) {
    final layer3 = (json['layer_results'] ?? {})['layer3_dns_whois'] ?? {};
    final layer4 = (json['layer_results'] ?? {})['layer4_ssl_tls'] ?? {};
    final certAgeDays = layer4['cert_age_days'];
    final certAgeStr = certAgeDays != null ? '$certAgeDays days' : 'Unknown';

    return PhishingResult(
      isSafe: json['safe'] ?? true,
      sslStatus: json['ssl_status'] ?? 'Unknown',
      domainAge: json['domain_age'] ?? 'Unknown',
      blacklistStatus: json['blacklist_status'] ?? 'Not Found',
      phishingScore: json['phishing_score'] ?? 0,
      verdict: json['verdict'] ?? '',
      flags: List<String>.from(json['flags'] ?? []),
      layerScores: Map<String, dynamic>.from(json['layer_scores'] ?? {}),
      layerResults: Map<String, dynamic>.from(json['layer_results'] ?? {}),
      timings: Map<String, dynamic>.from(json['timings'] ?? {}),
      llmVerdict: json['llm_verdict'],
      threatProfile: json['threat_profile'] != null
          ? Map<String, dynamic>.from(json['threat_profile'])
          : null,
      creationDate: layer3['creation_date'] ?? 'Unknown',
      expiryDate: layer3['expiration_date'] ?? 'Unknown',
      registrarName: layer3['registrar'] ?? 'Unknown',
      registrantName: layer3['registrant'] ?? 'Unknown',
      ipAddress: layer3['resolved_ip'] ?? 'Unknown',
      certAge: certAgeStr,
    );
  }
}

// ─────────────────────────────────────────────────────────
// SSE Event callbacks for streaming scan
// ─────────────────────────────────────────────────────────
typedef OnPhaseCallback = void Function(String phase, String message);
typedef OnBrain1Callback = void Function(double staticScore, List<String> permissions, double timeSec);
typedef OnBrain2Callback = void Function(double dynamicScore, double timeSec);
typedef OnBrain3ContextCallback = void Function(Map<String, dynamic> blueprint, String prompt, double timeSec, String? error);
typedef OnLlmTokenCallback = void Function(String token);
typedef OnDoneCallback = void Function(String filename, Map<String, dynamic> timings);
typedef OnErrorCallback = void Function(String message);
typedef OnProgressCallback = void Function(double progress, String status);
typedef OnQueueCallback = void Function(int position, int estimatedWaitSec, String message);
typedef OnQueueTaskIdCallback = void Function(String taskId);

// ─────────────────────────────────────────────────────────
// Main API Service
// ─────────────────────────────────────────────────────────
class ApiService {
  /// Check if the backend is reachable.
  static Future<bool> healthCheck() async {
    try {
      final response = await http.get(
        Uri.parse(ApiConfig.healthEndpoint),
      ).timeout(ApiConfig.connectTimeout);
      return response.statusCode == 200;
    } catch (_) {
      return false;
    }
  }

  /// Upload APK for non-streaming scan (legacy endpoint).
  /// Returns the full [ScanResult] after all analysis is complete.
  static Future<ScanResult> scanApk(String filePath) async {
    final file = File(filePath);
    if (!await file.exists()) {
      throw Exception('APK file not found: $filePath');
    }

    final fileSize = await file.length();
    if (fileSize > ApiConfig.maxApkSizeBytes) {
      throw Exception('File size exceeds ${ApiConfig.maxApkSizeBytes ~/ (1024 * 1024)}MB limit');
    }

    final request = http.MultipartRequest('POST', Uri.parse(ApiConfig.scanEndpoint));
    request.files.add(await http.MultipartFile.fromPath('file', filePath));

    final streamedResponse = await request.send().timeout(ApiConfig.scanTimeout);
    final response = await http.Response.fromStream(streamedResponse);

    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['message'] ?? 'Scan failed with status ${response.statusCode}');
    }

    final json = jsonDecode(response.body);
    return ScanResult.fromJson(json);
  }

  /// Upload APK for SSE streaming scan.
  /// This replicates the exact SSE protocol used by the React frontend.
  /// Progress and results are delivered via callbacks.
  static Future<ScanResult> scanApkStream({
    required String filePath,
    String? endpoint,
    OnPhaseCallback? onPhase,
    OnBrain1Callback? onBrain1,
    OnBrain2Callback? onBrain2,
    OnBrain3ContextCallback? onBrain3Context,
    OnLlmTokenCallback? onLlmToken,
    OnDoneCallback? onDone,
    OnErrorCallback? onError,
    OnProgressCallback? onProgress,
    OnQueueCallback? onQueue,
    OnQueueTaskIdCallback? onQueueTaskId,
  }) async {
    final file = File(filePath);
    if (!await file.exists()) {
      throw Exception('APK file not found: $filePath');
    }

    final fileSize = await file.length();
    if (fileSize > ApiConfig.maxApkSizeBytes) {
      throw Exception('File size exceeds ${ApiConfig.maxApkSizeBytes ~/ (1024 * 1024)}MB limit');
    }

    // Build multipart request manually for streaming response
    final urlStr = endpoint ?? ApiConfig.scanStreamEndpoint;
    final uri = Uri.parse(urlStr);
    final request = http.MultipartRequest('POST', uri);
    request.files.add(await http.MultipartFile.fromPath('file', filePath));

    // Report upload phase
    onProgress?.call(0.05, 'Uploading APK to server...');

    final streamedResponse = await request.send().timeout(ApiConfig.scanTimeout);

    if (streamedResponse.statusCode != 200) {
      final body = await streamedResponse.stream.bytesToString();
      try {
        final json = jsonDecode(body);
        throw Exception(json['message'] ?? 'Server error ${streamedResponse.statusCode}');
      } catch (e) {
        if (e is Exception && e.toString().contains('message')) rethrow;
        throw Exception('Server error: $e');
      }
    }

    onProgress?.call(0.15, 'Connected to analysis engine...');

    // Accumulate partial results
    double staticScore = 0;
    double dynamicScore = 0;
    List<String> permissions = [];
    String llmAnalysis = '';
    String llmPrompt = '';
    Map<String, dynamic> appBlueprint = {};
    Map<String, dynamic> timings = {};
    String filename = file.path.split(Platform.pathSeparator).last;
    final llmBuffer = StringBuffer();

    // Parse SSE stream
    String sseBuffer = '';
    await for (final chunk in streamedResponse.stream.transform(utf8.decoder)) {
      sseBuffer += chunk;

      // Split on double newlines (SSE event separator)
      final parts = sseBuffer.split('\n\n');
      sseBuffer = parts.removeLast(); // Keep incomplete event in buffer

      for (final part in parts) {
        if (part.trim().isEmpty) continue;

        String eventType = 'message';
        String dataStr = '';

        for (final line in part.split('\n')) {
          if (line.startsWith('event: ')) {
            eventType = line.substring(7).trim();
          } else if (line.startsWith('data: ')) {
            dataStr += line.substring(6);
          }
        }

        if (dataStr.isEmpty) continue;

        Map<String, dynamic> data;
        try {
          data = jsonDecode(dataStr);
        } catch (_) {
          continue;
        }

        // Handle each SSE event type (matches app.py _sse_event types)
        switch (eventType) {
          case 'phase':
            final phase = data['phase'] as String? ?? '';
            final message = data['message'] as String? ?? '';
            onPhase?.call(phase, message);

            // Update progress based on phase
            switch (phase) {
              case 'brain1':
                onProgress?.call(0.20, 'Brain 1: Static Analysis...');
                break;
              case 'brain2':
                onProgress?.call(0.40, 'Brain 2: Dynamic Sandbox...');
                break;
              case 'brain3_extract':
                onProgress?.call(0.60, 'Brain 3: Extracting Blueprint...');
                break;
              case 'brain3_stream':
                onProgress?.call(0.80, 'Brain 3: Analyzing Threat Intel...');
                break;
            }
            break;

          case 'queue_task_id':
            final taskId = data['task_id'] as String? ?? '';
            onQueueTaskId?.call(taskId);
            break;
            
          case 'queue':
            final pos = data['position'] as int? ?? 0;
            final wait = data['estimated_wait_sec'] as int? ?? 0;
            final msg = data['message'] as String? ?? '';
            onQueue?.call(pos, wait, msg);
            onProgress?.call(0.30, 'Waiting in Emulator Queue (Position $pos)...');
            break;
            
          case 'queue_timeout':
            final msg = data['message'] as String? ?? 'Queue timeout';
            onError?.call(msg);
            break;

          case 'brain1':
            staticScore = (data['static_score'] ?? 0).toDouble();
            permissions = List<String>.from(data['permissions'] ?? []);
            final timeSec = (data['time_sec'] ?? 0).toDouble();
            onBrain1?.call(staticScore, permissions, timeSec);
            onProgress?.call(0.35, 'Static Analysis: ${staticScore.toStringAsFixed(1)}%');
            break;

          case 'brain2':
            dynamicScore = (data['dynamic_score'] ?? 0).toDouble();
            final timeSec = (data['time_sec'] ?? 0).toDouble();
            onBrain2?.call(dynamicScore, timeSec);
            onProgress?.call(0.55, 'Dynamic Analysis: ${dynamicScore.toStringAsFixed(1)}%');
            break;

          case 'brain3_context':
            appBlueprint = Map<String, dynamic>.from(data['app_blueprint'] ?? {});
            llmPrompt = data['llm_prompt'] ?? '';
            final timeSec = (data['extract_time_sec'] ?? 0).toDouble();
            final error = data['error'] as String?;
            onBrain3Context?.call(appBlueprint, llmPrompt, timeSec, error);
            onProgress?.call(0.70, 'Blueprint extracted...');
            break;

          case 'llm_token':
            final token = data['token'] as String? ?? '';
            llmBuffer.write(token);
            onLlmToken?.call(token);
            break;

          case 'brain3_done':
            llmAnalysis = llmBuffer.toString();
            onProgress?.call(0.95, 'AI Analysis complete...');
            break;

          case 'done':
            filename = data['filename'] ?? filename;
            timings = Map<String, dynamic>.from(data['timings'] ?? {});
            onDone?.call(filename, timings);
            onProgress?.call(1.0, 'Scan Complete!');
            break;

          case 'error':
            final message = data['message'] ?? 'Analysis failed';
            onError?.call(message);
            throw Exception(message);
        }
      }
    }

    // Build final result
    if (llmAnalysis.isEmpty) {
      llmAnalysis = llmBuffer.toString();
    }

    return ScanResult(
      filename: filename,
      staticScore: staticScore,
      dynamicScore: dynamicScore,
      permissions: permissions,
      llmAnalysis: llmAnalysis,
      llmPrompt: llmPrompt,
      appBlueprint: appBlueprint,
      timings: timings,
    );
  }

  /// Fast non-LLM scan (Static + Dynamic only). Used by Upload Section.
  static Future<ScanResult> scanQuick(
    String filePath, {
    OnProgressCallback? onProgress,
    OnQueueCallback? onQueue,
    OnQueueTaskIdCallback? onQueueTaskId,
  }) async {
    final completer = Completer<ScanResult>();
    double finalStaticScore = 0;
    double finalDynamicScore = 0;
    List<String> finalPermissions = [];

    try {
      await scanApkStream(
        filePath: filePath,
        endpoint: ApiConfig.scanQuickStreamEndpoint,
        onProgress: onProgress,
        onQueue: onQueue,
        onQueueTaskId: onQueueTaskId,
        onBrain1: (staticScore, permissions, timeSec) {
          finalStaticScore = staticScore;
          finalPermissions = permissions;
        },
        onBrain2: (dynamicScore, timeSec) {
          finalDynamicScore = dynamicScore;
        },
        onDone: (filename, timings) {
          completer.complete(ScanResult(
            filename: filename,
            staticScore: finalStaticScore,
            dynamicScore: finalDynamicScore,
            permissions: finalPermissions,
            llmAnalysis: '',
            llmPrompt: '',
            appBlueprint: {},
          ));
        },
        onError: (msg) {
          if (!completer.isCompleted) completer.completeError(Exception(msg));
        },
      );
    } catch (e) {
      if (!completer.isCompleted) completer.completeError(e);
    }

    return completer.future;
  }

  /// AI Deep Investigation (Brain 3 only). Used by Cyber Lab.
  static Future<void> labAnalyze({
    required String filePath,
    OnPhaseCallback? onPhase,
    OnBrain3ContextCallback? onBlueprint,
    OnLlmTokenCallback? onLlmToken,
    OnQueueCallback? onQueue,
    OnQueueTaskIdCallback? onQueueTaskId,
    void Function(String sessionId, String filename)? onDone,
    OnErrorCallback? onError,
  }) async {
    final file = File(filePath);
    if (!await file.exists()) throw Exception('APK file not found: $filePath');

    final request = http.MultipartRequest('POST', Uri.parse(ApiConfig.labAnalyzeEndpoint));
    request.files.add(await http.MultipartFile.fromPath('file', filePath));

    final streamedResponse = await request.send().timeout(ApiConfig.scanTimeout);

    if (streamedResponse.statusCode != 200) {
      final body = await streamedResponse.stream.bytesToString();
      onError?.call('Server error: $body');
      return;
    }

    String sseBuffer = '';
    await for (final chunk in streamedResponse.stream.transform(utf8.decoder)) {
      sseBuffer += chunk;
      final parts = sseBuffer.split('\n\n');
      sseBuffer = parts.removeLast();

      for (final part in parts) {
        if (part.trim().isEmpty) continue;
        String eventType = 'message';
        String dataStr = '';
        for (final line in part.split('\n')) {
          if (line.startsWith('event: ')) {
            eventType = line.substring(7).trim();
          } else if (line.startsWith('data: ')) {
            dataStr += line.substring(6);
          }
        }

        if (dataStr.isEmpty) continue;
        Map<String, dynamic> data;
        try { data = jsonDecode(dataStr); } catch (_) { continue; }

        switch (eventType) {
          case 'phase':
            onPhase?.call(data['phase'] ?? '', data['message'] ?? '');
            break;
          case 'queue':
            final pos = data['position'] as int? ?? 0;
            final wait = data['estimated_wait_sec'] as int? ?? 0;
            final msg = data['message'] as String? ?? '';
            onQueue?.call(pos, wait, msg);
            break;
          case 'queue_task_id':
            onQueueTaskId?.call(data['task_id'] ?? '');
            break;
          case 'brain3_context':
            onBlueprint?.call(
              Map<String, dynamic>.from(data['app_blueprint'] ?? {}),
              data['llm_prompt'] ?? '',
              0.0,
              data['error'],
            );
            break;
          case 'llm_token':
            onLlmToken?.call(data['token'] ?? '');
            break;
          case 'done':
            onDone?.call(data['session_id'] ?? '', data['filename'] ?? '');
            break;
          case 'error':
            onError?.call(data['message'] ?? 'Analysis failed');
            break;
        }
      }
    }
  }

  /// Chat with Your APK (Follow-up questions). Used by Cyber Lab.
  static Future<void> labChat({
    required String sessionId,
    required String question,
    OnLlmTokenCallback? onToken,
    VoidCallback? onDone,
    OnErrorCallback? onError,
  }) async {
    try {
      final request = http.Request('POST', Uri.parse(ApiConfig.labChatEndpoint))
        ..headers['Content-Type'] = 'application/json'
        ..body = jsonEncode({'session_id': sessionId, 'question': question});

      final streamedResponse = await request.send().timeout(ApiConfig.scanTimeout);

    if (streamedResponse.statusCode != 200) {
      final body = await streamedResponse.stream.bytesToString();
      onError?.call('Chat error: $body');
      return;
    }

    String sseBuffer = '';
    await for (final chunk in streamedResponse.stream.transform(utf8.decoder)) {
      sseBuffer += chunk;
      final parts = sseBuffer.split('\n\n');
      sseBuffer = parts.removeLast();

      for (final part in parts) {
        if (part.trim().isEmpty) continue;
        String eventType = 'message';
        String dataStr = '';
        for (final line in part.split('\n')) {
          if (line.startsWith('event: ')) {
            eventType = line.substring(7).trim();
          } else if (line.startsWith('data: ')) {
            dataStr += line.substring(6);
          }
        }

        if (dataStr.isEmpty) continue;
        Map<String, dynamic> data;
        try { data = jsonDecode(dataStr); } catch (_) { continue; }

        switch (eventType) {
          case 'chat_token':
            onToken?.call(data['token'] ?? '');
            break;
          case 'chat_done':
            onDone?.call();
            break;
          case 'error':
            onError?.call(data['message'] ?? 'Chat failed');
            break;
        }
      }
    }
    } catch (e) {
      onError?.call('Network error: $e');
    }
  }

  /// General AI Chatbot (Home Page). Connects to Gemma4:12b.
  static Future<void> generalChat({
    required List<Map<String, dynamic>> messages,
    OnLlmTokenCallback? onToken,
    VoidCallback? onDone,
    OnErrorCallback? onError,
  }) async {
    try {
      final request = http.Request('POST', Uri.parse(ApiConfig.generalChatEndpoint))
        ..headers['Content-Type'] = 'application/json'
        ..body = jsonEncode({'messages': messages});

      final streamedResponse = await request.send().timeout(ApiConfig.scanTimeout);

      if (streamedResponse.statusCode != 200) {
        final body = await streamedResponse.stream.bytesToString();
        onError?.call('Chat error: $body');
        return;
      }

      String sseBuffer = '';
      await for (final chunk in streamedResponse.stream.transform(utf8.decoder)) {
        sseBuffer += chunk;
        final parts = sseBuffer.split('\n\n');
        sseBuffer = parts.removeLast();

        for (final part in parts) {
          if (part.trim().isEmpty) continue;
          String eventType = 'message';
          String dataStr = '';
          for (final line in part.split('\n')) {
            if (line.startsWith('event: ')) {
              eventType = line.substring(7).trim();
            } else if (line.startsWith('data: ')) {
              dataStr += line.substring(6);
            }
          }

          if (dataStr.isEmpty) continue;
          Map<String, dynamic> data;
          try { data = jsonDecode(dataStr); } catch (_) { continue; }

          switch (eventType) {
            case 'chat_token':
              onToken?.call(data['token'] ?? '');
              break;
            case 'chat_done':
              onDone?.call();
              break;
            case 'error':
              onError?.call(data['message'] ?? 'Chat failed');
              break;
          }
        }
      }
    } catch (e) {
      onError?.call('Network error: $e');
    }
  }

  /// Analyze a URL for phishing threats (7-Layer Phishing Fortress).
  /// Uses the non-streaming endpoint for a quick result.
  static Future<PhishingResult> checkPhishing(String url, {bool includeLlm = false}) async {
    try {
      final response = await http.post(
        Uri.parse(ApiConfig.phishingEndpoint),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'url': url, 'include_llm': includeLlm}),
      ).timeout(ApiConfig.phishingTimeout);

      if (response.statusCode != 200) {
        final body = jsonDecode(response.body);
        throw Exception('BackendError: ${body['message'] ?? 'Phishing check failed'}');
      }

      final json = jsonDecode(response.body);
      return PhishingResult.fromJson(json);
    } catch (e) {
      // If backend is unreachable, fall back to local heuristic analysis
      if (e is Exception && e.toString().contains('BackendError:')) {
        throw Exception(e.toString().replaceAll('Exception: BackendError: ', ''));
      }
      return _localPhishingCheck(url);
    }
  }

  /// Cancels an active wait in the emulator queue.
  static Future<bool> cancelQueueTask(String taskId) async {
    try {
      final response = await http.post(
        Uri.parse(ApiConfig.queueCancelEndpoint),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'task_id': taskId}),
      ).timeout(ApiConfig.connectTimeout);
      
      return response.statusCode == 200;
    } catch (_) {
      return false;
    }
  }

  /// Stream phishing analysis results layer-by-layer via SSE.
  /// Callbacks fire as each layer completes, giving real-time progress.
  static Future<void> streamPhishingAnalysis(
    String url, {
    bool includeLlm = true,
    void Function(String phase, String message)? onPhase,
    void Function(Map<String, dynamic> layerData)? onLayerResult,
    void Function(Map<String, dynamic> scoreData)? onScore,
    void Function(Map<String, dynamic> profileData)? onThreatProfile,
    void Function(String token)? onLlmToken,
    void Function()? onLlmDone,
    void Function(Map<String, dynamic> doneData)? onDone,
    void Function(String message)? onError,
  }) async {
    final request = http.Request(
      'POST',
      Uri.parse(ApiConfig.phishingStreamEndpoint),
    );
    request.headers['Content-Type'] = 'application/json';
    request.body = jsonEncode({'url': url, 'include_llm': includeLlm});

    try {
      final client = http.Client();
      final response = await client.send(request).timeout(ApiConfig.phishingStreamTimeout);

      if (response.statusCode != 200) {
        final bodyStr = await response.stream.bytesToString();
        String errorMsg = 'Server returned status ${response.statusCode}';
        try {
          final bodyJson = jsonDecode(bodyStr);
          if (bodyJson['message'] != null) {
            errorMsg = bodyJson['message'];
          }
        } catch (_) {}
        onError?.call(errorMsg);
        client.close();
        return;
      }

      String buffer = '';
      await for (final chunk in response.stream.transform(utf8.decoder)) {
        buffer += chunk;
        while (buffer.contains('\n\n')) {
          final idx = buffer.indexOf('\n\n');
          final rawEvent = buffer.substring(0, idx);
          buffer = buffer.substring(idx + 2);

          String? eventType;
          String? eventData;
          for (final line in rawEvent.split('\n')) {
            if (line.startsWith('event: ')) {
              eventType = line.substring(7).trim();
            } else if (line.startsWith('data: ')) {
              eventData = line.substring(6);
            }
          }

          if (eventType == null || eventData == null) continue;

          Map<String, dynamic> data;
          try {
            data = jsonDecode(eventData);
          } catch (_) {
            continue;
          }

          switch (eventType) {
            case 'phase':
              onPhase?.call(data['phase'] ?? '', data['message'] ?? '');
              break;
            case 'layer_result':
              onLayerResult?.call(data);
              break;
            case 'score':
              onScore?.call(data);
              break;
            case 'threat_profile':
              onThreatProfile?.call(data);
              break;
            case 'llm_token':
              onLlmToken?.call(data['token'] ?? '');
              break;
            case 'llm_done':
              onLlmDone?.call();
              break;
            case 'done':
              onDone?.call(data);
              break;
            case 'error':
              onError?.call(data['message'] ?? 'Analysis failed');
              break;
          }
        }
      }
      client.close();
    } catch (e) {
      onError?.call('Stream connection failed: ${e.toString().replaceFirst("Exception: ", "")}');
    }
  }

  /// Local fallback phishing check when backend is unavailable.
  /// Uses basic heuristics — Layer 1 equivalent only.
  static PhishingResult _localPhishingCheck(String url) {
    final lowerUrl = url.toLowerCase();
    final List<String> flags = [];
    int score = 0;

    // Check for suspicious keywords
    const suspiciousKeywords = [
      'login', 'signin', 'verify', 'update', 'secure', 'account',
      'bank', 'password', 'credential', 'confirm', 'suspend',
    ];
    for (final keyword in suspiciousKeywords) {
      if (lowerUrl.contains(keyword)) {
        score += 15;
        flags.add('Contains suspicious keyword: "$keyword"');
      }
    }

    // Check for IP address instead of domain
    if (RegExp(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}').hasMatch(lowerUrl)) {
      score += 30;
      flags.add('Uses raw IP address instead of domain name');
    }

    // Check for excessive subdomains
    try {
      final uri = Uri.parse(url);
      final parts = uri.host.split('.');
      if (parts.length > 4) {
        score += 20;
        flags.add('Excessive subdomains detected (${parts.length} levels)');
      }
    } catch (_) {}

    // Check for non-standard ports
    try {
      final uri = Uri.parse(url);
      if (uri.hasPort && uri.port != 80 && uri.port != 443) {
        score += 10;
        flags.add('Uses non-standard port: ${uri.port}');
      }
    } catch (_) {}

    // Check for HTTP (not HTTPS)
    if (lowerUrl.startsWith('http://')) {
      score += 15;
      flags.add('No SSL encryption (HTTP only)');
    }

    // Check for URL shorteners
    const shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd'];
    for (final s in shorteners) {
      if (lowerUrl.contains(s)) {
        score += 15;
        flags.add('Uses URL shortener service: $s');
      }
    }

    // Check for very long URLs
    if (url.length > 200) {
      score += 10;
      flags.add('Unusually long URL (${url.length} characters)');
    }

    score = score.clamp(0, 100);

    return PhishingResult(
      isSafe: score < 40,
      sslStatus: lowerUrl.startsWith('https://') ? 'Valid (HTTPS)' : 'Missing (HTTP)',
      domainAge: 'Unknown (offline analysis)',
      blacklistStatus: 'Not checked (offline)',
      phishingScore: score,
      verdict: score >= 70
          ? 'HIGH RISK — Likely phishing attempt'
          : score >= 40
              ? 'SUSPICIOUS — Exercise caution'
              : 'LOW RISK — Appears legitimate',
      flags: flags,
    );
  }
}

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'localization.dart';
import 'entrance_fader.dart';
import 'utils.dart';
import 'api_service.dart';
import 'scan_history_service.dart';

class PhishingPage extends StatefulWidget {
  const PhishingPage({super.key});

  @override
  State<PhishingPage> createState() => _PhishingPageState();
}

class _PhishingPageState extends State<PhishingPage> with TickerProviderStateMixin {
  final TextEditingController _linkController = TextEditingController();
  bool _isAnalyzing = false;
  PhishingResult? _analysisResult;

  // Streaming state
  String _currentPhaseMessage = '';
  final List<Map<String, dynamic>> _layerResults = [];
  Map<String, dynamic>? _scoreData;
  Map<String, dynamic>? _threatProfile;
  String _llmVerdict = '';
  bool _llmStreaming = false;
  bool _isStreaming = false;

  // Layer info for display
  static const _layerNames = [
    'URL DNA Analysis',
    'Threat Intelligence',
    'DNS & WHOIS',
    'SSL/TLS Inspection',
    'Page Content Analysis',
    'ML Classifier',
    'LLM Verdict',
  ];

  static const _layerIcons = [
    Icons.fingerprint_rounded,
    Icons.shield_rounded,
    Icons.dns_rounded,
    Icons.lock_rounded,
    Icons.web_rounded,
    Icons.psychology_rounded,
    Icons.smart_toy_rounded,
  ];

  @override
  void dispose() {
    _linkController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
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
          s.linkScan,
          style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold, fontSize: 20),
        ),
        centerTitle: true,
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
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 24),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const SizedBox(height: 30),
                  EntranceFader(
                    delay: const Duration(milliseconds: 400),
                    duration: const Duration(milliseconds: 1000),
                    child: _buildLinkInputSection(isDark, s),
                  ),
                  const SizedBox(height: 40),
                  EntranceFader(
                    delay: const Duration(milliseconds: 800),
                    duration: const Duration(milliseconds: 1000),
                    child: Text(
                      s.analysisSummary,
                      style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                    ),
                  ),
                  const SizedBox(height: 20),
                  EntranceFader(
                    delay: const Duration(milliseconds: 1000),
                    duration: const Duration(milliseconds: 1200),
                    child: _isStreaming
                        ? _buildStreamingState(isDark)
                        : _isAnalyzing
                            ? _buildAnalyzingState(isDark, s)
                            : (_analysisResult == null ? _buildResultsPlaceholder(isDark, s) : _buildAnalysisReport(isDark, s)),
                  ),
                  const SizedBox(height: 100),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  // ──────────────────────────────────────────────────────
  // STREAMING STATE — Shows layer-by-layer progress
  // ──────────────────────────────────────────────────────
  Widget _buildStreamingState(bool isDark) {
    return Column(
      children: [
        // Current phase indicator
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: const Color(0xFF4CAF50).withValues(alpha: 0.3)),
          ),
          child: Row(
            children: [
              SizedBox(
                width: 24, height: 24,
                child: CircularProgressIndicator(
                  strokeWidth: 2.5,
                  color: const Color(0xFF4CAF50),
                  backgroundColor: Colors.grey.withValues(alpha: 0.15),
                ),
              ),
              const SizedBox(width: 16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      _currentPhaseMessage.isNotEmpty ? _currentPhaseMessage : 'Initializing analysis...',
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                        color: isDark ? Colors.white : const Color(0xFF081B3A),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      '${_layerResults.length} of 7 layers complete',
                      style: TextStyle(fontSize: 12, color: Colors.grey[500]),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // Layer results as they come in
        ..._buildLayerCards(isDark),

        // Score card (appears after all 6 layers)
        if (_scoreData != null) ...[
          const SizedBox(height: 16),
          _buildScoreCard(isDark),
        ],

        // Threat Profile card ("URL True Motive")
        if (_threatProfile != null) ...[
          const SizedBox(height: 16),
          _buildThreatProfileCard(isDark),
        ],

        // LLM streaming section
        if (_llmStreaming || _llmVerdict.isNotEmpty) ...[
          const SizedBox(height: 16),
          _buildLLMCard(isDark),
        ],
      ],
    );
  }

  List<Widget> _buildLayerCards(bool isDark) {
    final cards = <Widget>[];
    for (int i = 0; i < _layerResults.length; i++) {
      final layer = _layerResults[i];
      final layerNum = layer['layer'] as int? ?? (i + 1);
      final name = layer['name'] as String? ?? _layerNames[layerNum - 1];
      final score = layer['score'] as int? ?? 0;
      final flags = List<String>.from(layer['flags'] ?? []);
      final timeSec = (layer['time_sec'] as num?)?.toDouble() ?? 0.0;

      final icon = layerNum <= _layerIcons.length ? _layerIcons[layerNum - 1] : Icons.layers_rounded;
      final isClean = score == 0;
      final statusColor = isClean
          ? const Color(0xFF4CAF50)
          : score >= 20
              ? const Color(0xFFF44336)
              : const Color(0xFFFF9800);

      cards.add(Padding(
        padding: const EdgeInsets.only(bottom: 10),
        child: Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: statusColor.withValues(alpha: 0.25)),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Container(
                    width: 36, height: 36,
                    decoration: BoxDecoration(
                      color: statusColor.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Icon(icon, color: statusColor, size: 20),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Layer $layerNum: $name',
                          style: TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                            color: isDark ? Colors.white : const Color(0xFF081B3A),
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          '${timeSec.toStringAsFixed(2)}s',
                          style: TextStyle(fontSize: 11, color: Colors.grey[500]),
                        ),
                      ],
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    decoration: BoxDecoration(
                      color: statusColor.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text(
                      isClean ? 'CLEAR' : '+$score',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.bold,
                        color: statusColor,
                      ),
                    ),
                  ),
                ],
              ),
              if (flags.isNotEmpty) ...[
                const SizedBox(height: 10),
                ...flags.take(3).map((flag) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.warning_amber_rounded, size: 14, color: Colors.orange[700]),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          flag,
                          style: TextStyle(fontSize: 11, color: Colors.grey[600], height: 1.3),
                        ),
                      ),
                    ],
                  ),
                )),
                if (flags.length > 3)
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Text(
                      '+ ${flags.length - 3} more flags',
                      style: TextStyle(fontSize: 11, color: Colors.grey[500], fontStyle: FontStyle.italic),
                    ),
                  ),
              ],
            ],
          ),
        ),
      ));
    }
    return cards;
  }

  Widget _buildScoreCard(bool isDark) {
    final score = _scoreData?['phishing_score'] as int? ?? 0;
    final safe = _scoreData?['safe'] as bool? ?? true;
    final verdict = _scoreData?['verdict'] as String? ?? '';
    final color = safe ? const Color(0xFF4CAF50) : (score >= 70 ? const Color(0xFFF44336) : const Color(0xFFFF9800));

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.4), width: 1.5),
      ),
      child: Column(
        children: [
          Icon(
            safe ? Icons.verified_rounded : Icons.gpp_maybe_rounded,
            color: color,
            size: 40,
          ),
          const SizedBox(height: 12),
          Text(
            '$score/100',
            style: TextStyle(fontSize: 40, fontWeight: FontWeight.bold, color: color),
          ),
          const SizedBox(height: 6),
          Text(
            verdict,
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: color),
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: LinearProgressIndicator(
              value: score / 100,
              minHeight: 8,
              backgroundColor: Colors.grey.withValues(alpha: 0.1),
              valueColor: AlwaysStoppedAnimation<Color>(color),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLLMCard(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: const Color(0xFF9C27B0).withValues(alpha: 0.3)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 36, height: 36,
                decoration: BoxDecoration(
                  color: const Color(0xFF9C27B0).withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: const Icon(Icons.smart_toy_rounded, color: Color(0xFF9C27B0), size: 20),
              ),
              const SizedBox(width: 12),
              Text(
                'Layer 7: AI Threat Intelligence',
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w600,
                  color: isDark ? Colors.white : const Color(0xFF081B3A),
                ),
              ),
              if (_llmStreaming) ...[
                const Spacer(),
                SizedBox(
                  width: 16, height: 16,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    color: const Color(0xFF9C27B0),
                    backgroundColor: Colors.grey.withValues(alpha: 0.15),
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 14),
          Text(
            _llmVerdict.isEmpty ? 'Generating...' : _llmVerdict,
            style: TextStyle(
              fontSize: 13,
              height: 1.6,
              color: isDark ? Colors.white70 : Colors.black87,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildAnalyzingState(bool isDark, S s) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(40),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(30),
      ),
      child: Column(
        children: [
          const CircularProgressIndicator(color: Color(0xFF4CAF50)),
          const SizedBox(height: 25),
          Text(
            "Analyzing Security Protocols...",
            style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
          ),
          const SizedBox(height: 10),
          const Text("Running 7-Layer Phishing Fortress", style: TextStyle(color: Colors.grey, fontSize: 12)),
        ],
      ),
    );
  }

  Widget _buildAnalysisReport(bool isDark, S s) {
    final result = _analysisResult!;
    final color = result.isSafe ? const Color(0xFF4CAF50) : const Color(0xFFF44336);

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(30),
        border: Border.all(color: color.withValues(alpha: 0.3), width: 1.5),
      ),
      child: Column(
        children: [
          Row(
            children: [
              Icon(result.isSafe ? Icons.verified_rounded : Icons.gpp_maybe_rounded, color: color, size: 30),
              const SizedBox(width: 15),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      result.isSafe ? "URL is Safe" : "URL is Suspicious!",
                      style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold, color: color),
                    ),
                    if (result.verdict.isNotEmpty)
                      Text(
                        result.verdict,
                        style: TextStyle(fontSize: 11, color: Colors.grey[600]),
                      ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 20),
          // Phishing Score Indicator
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: color.withValues(alpha: 0.05),
              borderRadius: BorderRadius.circular(16),
            ),
            child: Column(
              children: [
                Text('Phishing Risk Score', style: TextStyle(fontSize: 12, color: Colors.grey[600])),
                const SizedBox(height: 8),
                Text(
                  '${result.phishingScore}/100',
                  style: TextStyle(fontSize: 36, fontWeight: FontWeight.bold, color: color),
                ),
                const SizedBox(height: 8),
                ClipRRect(
                  borderRadius: BorderRadius.circular(8),
                  child: LinearProgressIndicator(
                    value: result.phishingScore / 100,
                    minHeight: 8,
                    backgroundColor: Colors.grey.withValues(alpha: 0.1),
                    valueColor: AlwaysStoppedAnimation<Color>(color),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),
          const Divider(),
          const SizedBox(height: 10),
          // Screenshot section
          Align(
            alignment: Alignment.centerLeft,
            child: Text(
              'Website Preview',
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.bold,
                color: isDark ? Colors.white70 : Colors.black87,
              ),
            ),
          ),
          const SizedBox(height: 10),
          ClipRRect(
            borderRadius: BorderRadius.circular(12),
            child: Image.network(
              'https://image.thum.io/get/width/600/crop/800/${_linkController.text}',
              width: double.infinity,
              height: 200,
              fit: BoxFit.cover,
              loadingBuilder: (context, child, loadingProgress) {
                if (loadingProgress == null) return child;
                return Container(
                  width: double.infinity,
                  height: 200,
                  color: isDark ? const Color(0xFF1A1D24) : Colors.grey[200],
                  child: Center(
                    child: CircularProgressIndicator(
                      value: loadingProgress.expectedTotalBytes != null
                          ? loadingProgress.cumulativeBytesLoaded / loadingProgress.expectedTotalBytes!
                          : null,
                      color: const Color(0xFF4CAF50),
                    ),
                  ),
                );
              },
              errorBuilder: (context, error, stackTrace) {
                return Container(
                  width: double.infinity,
                  height: 200,
                  color: isDark ? const Color(0xFF1A1D24) : Colors.grey[200],
                  child: Center(
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(Icons.broken_image_rounded, size: 40, color: Colors.grey[500]),
                        const SizedBox(height: 8),
                        Text('Preview unavailable', style: TextStyle(color: Colors.grey[500])),
                      ],
                    ),
                  ),
                );
              },
            ),
          ),
          const SizedBox(height: 20),
          const Divider(),
          const SizedBox(height: 10),

          // Detailed report from backend
          Align(
            alignment: Alignment.centerLeft,
            child: Text(
              'Domain & Registration Details',
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.bold,
                color: isDark ? Colors.white70 : Colors.black87,
              ),
            ),
          ),
          const SizedBox(height: 8),
          _buildReportDetail("SSL Status", result.sslStatus, result.sslStatus.contains('Valid'), isDark),
          _buildReportDetail("Global Blacklist", result.blacklistStatus, result.blacklistStatus.contains('Not Found') || result.blacklistStatus.contains('Not checked'), isDark),
          _buildReportDetail("Domain Age", result.domainAge, !result.domainAge.contains('Day') && !result.domainAge.contains('New'), isDark),
          _buildReportDetail("Certificate Age", result.certAge, result.certAge != 'Unknown', isDark),
          _buildInfoDetail("Registration Date", result.creationDate, isDark),
          _buildInfoDetail("Expiry Date", result.expiryDate, isDark),
          _buildInfoDetail("Registrar", result.registrarName, isDark),
          _buildInfoDetail("Registrant", result.registrantName, isDark),
          _buildInfoDetail("IP Address", result.ipAddress, isDark),
          // Flags section
          if (result.flags.isNotEmpty) ...[
            const SizedBox(height: 15),
            const Divider(),
            const SizedBox(height: 10),
            Align(
              alignment: Alignment.centerLeft,
              child: Text(
                'Detected Flags (${result.flags.length})',
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.bold,
                  color: isDark ? Colors.white70 : Colors.black87,
                ),
              ),
            ),
            const SizedBox(height: 8),
            ...result.flags.map((flag) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.warning_amber_rounded, size: 16, color: Colors.orange[700]),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      flag,
                      style: TextStyle(fontSize: 12, color: Colors.grey[700], height: 1.3),
                    ),
                  ),
                ],
              ),
            )),
          ],
          // Threat Profile ("URL True Motive") section
          if (result.threatProfile != null) ...[
            const SizedBox(height: 15),
            const Divider(),
            const SizedBox(height: 10),
            _buildThreatProfileSection(result.threatProfile!, isDark),
          ],
          // LLM Verdict section (if available)
          if (result.llmVerdict != null && result.llmVerdict!.isNotEmpty) ...[
            const SizedBox(height: 15),
            const Divider(),
            const SizedBox(height: 10),
            Row(
              children: [
                const Icon(Icons.smart_toy_rounded, size: 18, color: Color(0xFF9C27B0)),
                const SizedBox(width: 8),
                Text(
                  'AI Threat Intelligence',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.bold,
                    color: isDark ? Colors.white70 : Colors.black87,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              result.llmVerdict!,
              style: TextStyle(fontSize: 12, color: Colors.grey[700], height: 1.5),
            ),
          ],
          const SizedBox(height: 20),
          SizedBox(
            width: double.infinity,
            child: TextButton(
              onPressed: () => setState(() {
                _analysisResult = null;
                _layerResults.clear();
                _scoreData = null;
                _threatProfile = null;
                _llmVerdict = '';
              }),
              child: const Text("CLEAR RESULTS", style: TextStyle(color: Colors.grey, fontWeight: FontWeight.bold)),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildReportDetail(String label, String value, bool status, bool isDark) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
          Flexible(
            child: Text(
              value,
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: status ? const Color(0xFF4CAF50) : const Color(0xFFF44336)),
              textAlign: TextAlign.end,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildInfoDetail(String label, String value, bool isDark) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w500)),
          Flexible(
            child: Text(
              value,
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: isDark ? Colors.white70 : Colors.black87),
              textAlign: TextAlign.end,
            ),
          ),
        ],
      ),
    );
  }

  // ──────────────────────────────────────────────────────
  // THREAT PROFILE CARD — "URL True Motive"
  // Shows during streaming and in final report
  // ──────────────────────────────────────────────────────

  static const _categoryColors = {
    'MALWARE_DISTRIBUTION': Color(0xFFD32F2F),
    'CREDENTIAL_HARVESTING': Color(0xFFE65100),
    'FINANCIAL_FRAUD': Color(0xFFC62828),
    'PHISHING_REDIRECT': Color(0xFFEF6C00),
    'DATA_EXFILTRATION': Color(0xFF6A1B9A),
    'SOCIAL_ENGINEERING': Color(0xFFF57F17),
    'SUSPICIOUS_INFRASTRUCTURE': Color(0xFF455A64),
    'UNCLASSIFIED_THREAT': Color(0xFF757575),
  };

  static const _categoryIcons = {
    'MALWARE_DISTRIBUTION': Icons.bug_report_rounded,
    'CREDENTIAL_HARVESTING': Icons.password_rounded,
    'FINANCIAL_FRAUD': Icons.account_balance_rounded,
    'PHISHING_REDIRECT': Icons.swap_calls_rounded,
    'DATA_EXFILTRATION': Icons.cloud_download_rounded,
    'SOCIAL_ENGINEERING': Icons.psychology_alt_rounded,
    'SUSPICIOUS_INFRASTRUCTURE': Icons.dns_rounded,
    'UNCLASSIFIED_THREAT': Icons.warning_rounded,
  };

  static const _categoryLabels = {
    'MALWARE_DISTRIBUTION': 'Malware Distribution',
    'CREDENTIAL_HARVESTING': 'Credential Harvesting',
    'FINANCIAL_FRAUD': 'Financial Fraud',
    'PHISHING_REDIRECT': 'Phishing Redirect',
    'DATA_EXFILTRATION': 'Data Exfiltration',
    'SOCIAL_ENGINEERING': 'Social Engineering',
    'SUSPICIOUS_INFRASTRUCTURE': 'Suspicious Infrastructure',
    'UNCLASSIFIED_THREAT': 'Unclassified Threat',
  };

  Widget _buildThreatProfileCard(bool isDark) {
    final profile = _threatProfile!;
    final category = profile['threat_category'] as String? ?? 'UNKNOWN_THREAT';
    final attackType = profile['attack_type'] as String? ?? 'Unknown';
    final goal = profile['attacker_goal'] as String? ?? '';
    final whatHappens = List<String>.from(profile['what_happens_if_opened'] ?? []);
    final victimImpact = List<String>.from(profile['victim_impact'] ?? []);
    final riskFactors = List<Map<String, dynamic>>.from(
      (profile['risk_factors'] as List?)?.map((e) => Map<String, dynamic>.from(e)) ?? [],
    );
    final similarAttacks = profile['similar_attacks'] as String? ?? '';

    final catColor = _categoryColors[category] ?? const Color(0xFF757575);
    final catIcon = _categoryIcons[category] ?? Icons.warning_rounded;
    final catLabel = _categoryLabels[category] ?? 'Unknown Threat';

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: catColor.withValues(alpha: 0.4), width: 1.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Header: Category badge
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: catColor.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(catIcon, color: catColor, size: 22),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'URL True Motive',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w500,
                        color: Colors.grey[500],
                        letterSpacing: 0.5,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      catLabel,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.bold,
                        color: catColor,
                      ),
                    ),
                  ],
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: catColor.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  attackType,
                  style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: catColor),
                ),
              ),
            ],
          ),

          const SizedBox(height: 16),

          // Attacker's Goal
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: catColor.withValues(alpha: 0.06),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: catColor.withValues(alpha: 0.15)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.gps_fixed_rounded, size: 14, color: catColor),
                    const SizedBox(width: 6),
                    Text(
                      "Attacker's Goal",
                      style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: catColor),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  goal,
                  style: TextStyle(
                    fontSize: 13,
                    color: isDark ? Colors.white70 : Colors.black87,
                    height: 1.5,
                  ),
                ),
              ],
            ),
          ),

          // What Happens If Opened
          if (whatHappens.isNotEmpty) ...[
            const SizedBox(height: 14),
            Row(
              children: [
                Icon(Icons.warning_amber_rounded, size: 16, color: Colors.orange[700]),
                const SizedBox(width: 6),
                Text(
                  'What Happens If You Open This Link',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.bold,
                    color: isDark ? Colors.white : const Color(0xFF081B3A),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            ...whatHappens.asMap().entries.map((entry) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Container(
                    width: 22, height: 22,
                    margin: const EdgeInsets.only(right: 8, top: 1),
                    decoration: BoxDecoration(
                      color: catColor.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: Center(
                      child: Text(
                        '${entry.key + 1}',
                        style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold, color: catColor),
                      ),
                    ),
                  ),
                  Expanded(
                    child: Text(
                      entry.value,
                      style: TextStyle(fontSize: 12, color: Colors.grey[600], height: 1.4),
                    ),
                  ),
                ],
              ),
            )),
          ],

          // Victim Impact chips
          if (victimImpact.isNotEmpty) ...[
            const SizedBox(height: 14),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: victimImpact.map((impact) => Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: catColor.withValues(alpha: 0.08),
                  borderRadius: BorderRadius.circular(20),
                  border: Border.all(color: catColor.withValues(alpha: 0.2)),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.error_outline_rounded, size: 12, color: catColor),
                    const SizedBox(width: 4),
                    Text(
                      impact,
                      style: TextStyle(fontSize: 11, fontWeight: FontWeight.w500, color: catColor),
                    ),
                  ],
                ),
              )).toList(),
            ),
          ],

          // Risk Factors
          if (riskFactors.isNotEmpty) ...[
            const SizedBox(height: 14),
            Text(
              'Risk Factors',
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.bold,
                color: isDark ? Colors.white : const Color(0xFF081B3A),
              ),
            ),
            const SizedBox(height: 8),
            ...riskFactors.take(5).map((rf) {
              final severity = rf['severity'] as String? ?? 'MEDIUM';
              final factor = rf['factor'] as String? ?? '';
              final sevColor = severity == 'CRITICAL'
                  ? const Color(0xFFD32F2F)
                  : severity == 'HIGH'
                      ? const Color(0xFFE65100)
                      : severity == 'MEDIUM'
                          ? const Color(0xFFF57F17)
                          : const Color(0xFF757575);
              return Padding(
                padding: const EdgeInsets.only(bottom: 5),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                      margin: const EdgeInsets.only(right: 8, top: 1),
                      decoration: BoxDecoration(
                        color: sevColor.withValues(alpha: 0.12),
                        borderRadius: BorderRadius.circular(4),
                      ),
                      child: Text(
                        severity,
                        style: TextStyle(fontSize: 9, fontWeight: FontWeight.bold, color: sevColor),
                      ),
                    ),
                    Expanded(
                      child: Text(
                        factor,
                        style: TextStyle(fontSize: 11, color: Colors.grey[600], height: 1.3),
                      ),
                    ),
                  ],
                ),
              );
            }),
          ],

          // Similar Attacks
          if (similarAttacks.isNotEmpty) ...[
            const SizedBox(height: 14),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: isDark ? Colors.white.withValues(alpha: 0.04) : Colors.grey[50],
                borderRadius: BorderRadius.circular(10),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.info_outline_rounded, size: 14, color: Colors.grey[500]),
                      const SizedBox(width: 6),
                      Text(
                        'Similar Known Attacks',
                        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: Colors.grey[500]),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Text(
                    similarAttacks,
                    style: TextStyle(fontSize: 11, color: Colors.grey[500], height: 1.4, fontStyle: FontStyle.italic),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  /// Embedded version for the non-streaming final report view
  Widget _buildThreatProfileSection(Map<String, dynamic> profile, bool isDark) {
    final category = profile['threat_category'] as String? ?? 'UNKNOWN_THREAT';
    final goal = profile['attacker_goal'] as String? ?? '';
    final whatHappens = List<String>.from(profile['what_happens_if_opened'] ?? []);
    final victimImpact = List<String>.from(profile['victim_impact'] ?? []);

    final catColor = _categoryColors[category] ?? const Color(0xFF757575);
    final catIcon = _categoryIcons[category] ?? Icons.warning_rounded;
    final catLabel = _categoryLabels[category] ?? 'Unknown Threat';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        // Category badge
        Row(
          children: [
            Icon(catIcon, size: 18, color: catColor),
            const SizedBox(width: 8),
            Text(
              'URL True Motive',
              style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold, color: isDark ? Colors.white70 : Colors.black87),
            ),
            const Spacer(),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: catColor.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(6),
              ),
              child: Text(catLabel, style: TextStyle(fontSize: 10, fontWeight: FontWeight.bold, color: catColor)),
            ),
          ],
        ),
        const SizedBox(height: 10),

        // Goal
        Text(
          goal,
          style: TextStyle(fontSize: 12, color: Colors.grey[700], height: 1.5),
        ),

        // What happens
        if (whatHappens.isNotEmpty) ...[
          const SizedBox(height: 10),
          ...whatHappens.asMap().entries.map((entry) => Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('${entry.key + 1}. ', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: catColor)),
                Expanded(child: Text(entry.value, style: TextStyle(fontSize: 12, color: Colors.grey[600], height: 1.3))),
              ],
            ),
          )),
        ],

        // Impact chips
        if (victimImpact.isNotEmpty) ...[
          const SizedBox(height: 10),
          Wrap(
            spacing: 6,
            runSpacing: 4,
            children: victimImpact.map((impact) => Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: catColor.withValues(alpha: 0.08),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(impact, style: TextStyle(fontSize: 10, fontWeight: FontWeight.w500, color: catColor)),
            )).toList(),
          ),
        ],
      ],
    );
  }

  Widget _buildLinkInputSection(bool isDark, S s) {
    return Container(
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(30),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.05), blurRadius: 20, offset: const Offset(0, 10)),
        ],
      ),
      child: Column(
        children: [
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: const Color(0xFF4CAF50).withValues(alpha: 0.1),
              shape: BoxShape.circle,
            ),
            child: const Icon(Icons.link_rounded, color: Color(0xFF4CAF50), size: 40),
          ),
          const SizedBox(height: 20),
          Text(
            s.linkScan,
            style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 10),
          Text(
            s.phishingScanDesc,
            textAlign: TextAlign.center,
            style: TextStyle(color: Colors.grey[600], fontSize: 13, height: 1.5),
          ),
          const SizedBox(height: 30),
          TextField(
            controller: _linkController,
            style: TextStyle(color: isDark ? Colors.white : Colors.black87),
            decoration: InputDecoration(
              hintText: s.enterUrl,
              hintStyle: const TextStyle(fontSize: 14, color: Colors.grey),
              filled: true,
              fillColor: isDark ? Colors.black.withValues(alpha: 0.2) : const Color(0xFFF8FAFF),
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(15),
                borderSide: BorderSide.none,
              ),
              contentPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 18),
              suffixIcon: _linkController.text.isNotEmpty
                  ? IconButton(
                      icon: const Icon(Icons.clear, size: 18, color: Colors.grey),
                      onPressed: () => setState(() => _linkController.clear()),
                    )
                  : null,
            ),
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: 25),
          // Quick Scan (Layers 1-6) button
          SizedBox(
            width: double.infinity,
            child: ElevatedButton(
              onPressed: (_isAnalyzing || _isStreaming) ? null : () => _analyzeLink(s, useStreaming: false),
              style: ElevatedButton.styleFrom(
                backgroundColor: const Color(0xFF4CAF50),
                foregroundColor: Colors.white,
                padding: const EdgeInsets.symmetric(vertical: 16),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                elevation: 4,
              ),
              child: Text(s.analyzeLink, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
            ),
          ),
          const SizedBox(height: 12),
          // Deep Scan (All 7 layers + LLM streaming) button
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: (_isAnalyzing || _isStreaming) ? null : () => _analyzeLink(s, useStreaming: true),
              icon: const Icon(Icons.smart_toy_rounded, size: 18),
              label: const Text('Deep Scan (with AI Analysis)', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
              style: OutlinedButton.styleFrom(
                foregroundColor: const Color(0xFF9C27B0),
                side: const BorderSide(color: Color(0xFF9C27B0), width: 1.5),
                padding: const EdgeInsets.symmetric(vertical: 14),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildResultsPlaceholder(bool isDark, S s) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(40),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(24),
        color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.5) : Colors.white.withValues(alpha: 0.5),
      ),
      child: Column(
        children: [
          Icon(Icons.search_off_rounded, color: Colors.grey[400], size: 60),
          const SizedBox(height: 20),
          Text(
            s.noActiveAnalysis,
            style: TextStyle(color: Colors.grey[500], fontWeight: FontWeight.w600, fontSize: 16),
          ),
          const SizedBox(height: 8),
          Text(
            s.scanUrlText,
            style: TextStyle(color: Colors.grey[400], fontSize: 12),
          ),
          const SizedBox(height: 16),
          // 7-Layer badge
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: [
                  const Color(0xFF4CAF50).withValues(alpha: 0.1),
                  const Color(0xFF9C27B0).withValues(alpha: 0.1),
                ],
              ),
              borderRadius: BorderRadius.circular(20),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.shield_rounded, size: 16, color: Color(0xFF4CAF50)),
                const SizedBox(width: 6),
                Text(
                  '7-Layer Phishing Fortress',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: Colors.grey[600],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// Quick Scan: non-streaming endpoint (Layers 1-6 only, fast)
  /// Deep Scan: SSE streaming with LLM verdict (all 7 layers)
  void _analyzeLink(S s, {required bool useStreaming}) async {
    if (_linkController.text.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text("Please enter a valid link")),
      );
      return;
    }

    // Reset all state
    setState(() {
      _isAnalyzing = !useStreaming;
      _isStreaming = useStreaming;
      _analysisResult = null;
      _layerResults.clear();
      _scoreData = null;
      _threatProfile = null;
      _llmVerdict = '';
      _llmStreaming = false;
      _currentPhaseMessage = '';
    });

    if (useStreaming) {
      // Deep Scan: SSE streaming layer-by-layer
      await _runStreamingAnalysis(s);
    } else {
      // Quick Scan: single request
      await _runQuickAnalysis(s);
    }
  }

  Future<void> _runQuickAnalysis(S s) async {
    try {
      final result = await ApiService.checkPhishing(_linkController.text);

      if (!mounted) return;

      // Save to history
      await ScanHistoryService.savePhishingResult(_linkController.text, result);

      setState(() {
        _isAnalyzing = false;
        _analysisResult = result;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isAnalyzing = false;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Analysis error: ${e.toString().replaceFirst("Exception: ", "")}'),
          backgroundColor: Colors.redAccent,
        ),
      );
    }
  }

  Future<void> _runStreamingAnalysis(S s) async {
    try {
      await ApiService.streamPhishingAnalysis(
        _linkController.text,
        includeLlm: true,
        onPhase: (phase, message) {
          if (!mounted) return;
          setState(() {
            _currentPhaseMessage = message;
          });
        },
        onLayerResult: (data) {
          if (!mounted) return;
          setState(() {
            _layerResults.add(data);
          });
        },
        onScore: (data) {
          if (!mounted) return;
          setState(() {
            _scoreData = data;
          });
        },
        onThreatProfile: (data) {
          if (!mounted) return;
          setState(() {
            _threatProfile = data;
          });
        },
        onLlmToken: (token) {
          if (!mounted) return;
          setState(() {
            _llmStreaming = true;
            _llmVerdict += token;
          });
        },
        onLlmDone: () {
          if (!mounted) return;
          setState(() {
            _llmStreaming = false;
          });
        },
        onDone: (data) {
          if (!mounted) return;
          // Build a PhishingResult from the streaming data for the report view
          final result = PhishingResult(
            isSafe: _scoreData?['safe'] ?? true,
            sslStatus: _scoreData?['ssl_status'] ?? 'Unknown',
            domainAge: _scoreData?['domain_age'] ?? 'Unknown',
            blacklistStatus: _scoreData?['blacklist_status'] ?? 'Not Found',
            phishingScore: _scoreData?['phishing_score'] ?? 0,
            verdict: _scoreData?['verdict'] ?? '',
            flags: List<String>.from(_scoreData?['flags'] ?? []),
            layerScores: Map<String, dynamic>.from(_scoreData?['layer_scores'] ?? {}),
            llmVerdict: _llmVerdict.isNotEmpty ? _llmVerdict : null,
            threatProfile: _threatProfile,
          );

          // Save to history
          ScanHistoryService.savePhishingResult(_linkController.text, result);

          setState(() {
            _isStreaming = false;
            _analysisResult = result;
          });
        },
        onError: (message) {
          if (!mounted) return;
          setState(() {
            _isStreaming = false;
          });
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text('Analysis error: $message'),
              backgroundColor: Colors.redAccent,
            ),
          );
        },
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isStreaming = false;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Stream error: ${e.toString().replaceFirst("Exception: ", "")}'),
          backgroundColor: Colors.redAccent,
        ),
      );
    }
  }
}

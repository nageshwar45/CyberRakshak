import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import 'package:permission_handler/permission_handler.dart';
import 'dart:io';
import 'dart:math' as math;
import 'history_page.dart';
import 'utils.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';
import 'api_service.dart';
import 'scan_history_service.dart';
import 'hash_service.dart';

class ScanPage extends StatefulWidget {
  final String? initialApkPath;
  const ScanPage({super.key, this.initialApkPath});

  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> with TickerProviderStateMixin {
  bool _isScanning = false;
  String? _scanningFileName;
  double _scanProgress = 0.0;
  bool _showReport = false;
  String _currentStatus = "";

  ScanResult? _scanResult;
  String? _errorMessage;

  // Hash Vault state
  bool _isHashing = false;
  bool _showVaultCard = false;
  VaultEntry? _vaultEntry;
  String? _currentApkHash;
  String? _pendingApkPath;
  int? _pendingApkSize;
  
  // Queue state
  String? _queueTaskId;
  int? _queuePosition;

  late AnimationController _scanSpinController;
  late AnimationController _scanPulseController;

  @override
  void initState() {
    super.initState();
    _scanSpinController = AnimationController(vsync: this, duration: const Duration(seconds: 3))..repeat();
    _scanPulseController = AnimationController(vsync: this, duration: const Duration(milliseconds: 800))..repeat(reverse: true);
    
    if (widget.initialApkPath != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        final fileName = widget.initialApkPath!.split(Platform.pathSeparator).last;
        _startQuickScan(widget.initialApkPath!, fileName, S.of(context));
      });
    }
  }

  @override
  void dispose() {
    _scanSpinController.dispose();
    _scanPulseController.dispose();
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
          child: ResponsiveButton(
            onTap: () => Navigator.pop(context),
            child: Container(
              decoration: BoxDecoration(
                color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.8) : Colors.white.withValues(alpha: 0.8),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Icon(Icons.arrow_back_ios_new_rounded, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 20),
            ),
          ),
        ),
        title: Text(
          s.dropApk,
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
              physics: const BouncingScrollPhysics(),
              padding: const EdgeInsets.symmetric(horizontal: 20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const SizedBox(height: 25),
                  EntranceFader(delay: const Duration(milliseconds: 100), child: ResponsiveButton(onTap: () => _showUploadBottomSheet(context, isDark, s), child: _buildDropApkCard(isDark, s))),
                  // Hashing indicator
                  if (_isHashing) ...[
                    const SizedBox(height: 25),
                    _buildHashingIndicator(isDark),
                  ],
                  // Vault Decision Card
                  if (_showVaultCard && _vaultEntry != null) ...[
                    const SizedBox(height: 25),
                    EntranceFader(
                      duration: const Duration(milliseconds: 600),
                      child: _buildVaultDecisionCard(isDark, s),
                    ),
                  ],
                  const SizedBox(height: 45),
                  EntranceFader(
                    delay: const Duration(milliseconds: 300),
                    child: Text(
                      s.scanResults,
                      style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                    ),
                  ),
                  const SizedBox(height: 20),
                  EntranceFader(delay: const Duration(milliseconds: 500), child: _buildScanResults(isDark, s)),
                  // Show error message if scan failed
                  if (_errorMessage != null) ...[
                    const SizedBox(height: 25),
                    _buildErrorCard(isDark),
                  ],
                  const SizedBox(height: 40),
                  EntranceFader(
                    delay: const Duration(milliseconds: 700),
                    child: ResponsiveButton(
                      onTap: () => Navigator.push(context, AppUtils.animatedRoute(const HistoryPage())),
                      child: _buildScanHistoryButton(s),
                    ),
                  ),
                  const SizedBox(height: 100),
                ],
              ),
            ),
          ),
          if (_showReport) _buildReportModal(isDark, s),
        ],
      ),
    );
  }

  Widget _buildHashingIndicator(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.3)),
      ),
      child: Row(
        children: [
          SizedBox(
            width: 24, height: 24,
            child: CircularProgressIndicator(
              strokeWidth: 2.5,
              color: const Color(0xFF3FA9F5),
              backgroundColor: Colors.grey.withValues(alpha: 0.15),
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  _currentStatus,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: isDark ? Colors.white : const Color(0xFF081B3A),
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  _scanningFileName ?? '',
                  style: TextStyle(fontSize: 11, color: Colors.grey[500]),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildVaultDecisionCard(bool isDark, S s) {
    final vault = _vaultEntry!;
    final isThreat = vault.isThreat;
    final statusColor = isThreat ? const Color(0xFFF44336) : const Color(0xFF4CAF50);
    final timeAgo = ScanHistoryService.timeAgo(vault.lastScannedAt);

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(28),
        border: Border.all(color: const Color(0xFF9C27B0).withValues(alpha: 0.3), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: const Color(0xFF9C27B0).withValues(alpha: 0.08),
            blurRadius: 20,
            offset: const Offset(0, 8),
          ),
        ],
      ),
      child: Column(
        children: [
          // Header — vault icon + title
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    colors: [
                      const Color(0xFF9C27B0).withValues(alpha: 0.15),
                      const Color(0xFF3FA9F5).withValues(alpha: 0.1),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(16),
                ),
                child: const Icon(Icons.fingerprint_rounded, color: Color(0xFF9C27B0), size: 28),
              ),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'APK Already Analyzed',
                      style: TextStyle(
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                        color: isDark ? Colors.white : const Color(0xFF081B3A),
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'SHA-256: ${HashService.formatHash(_currentApkHash ?? '')}',
                      style: TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: Colors.grey[500],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 20),

          // APK info bar
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            decoration: BoxDecoration(
              color: isDark ? Colors.black.withValues(alpha: 0.2) : const Color(0xFFF8FAFF),
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: [
                const Icon(Icons.android_rounded, color: Color(0xFF4CAF50), size: 20),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    vault.filename,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: isDark ? Colors.white : const Color(0xFF081B3A),
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                if (vault.fileSizeBytes > 0)
                  Text(
                    HashService.formatFileSize(vault.fileSizeBytes),
                    style: TextStyle(fontSize: 11, color: Colors.grey[500]),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 16),

          // Score cards row
          Row(
            children: [
              Expanded(
                child: _buildVaultScoreChip(
                  'Static',
                  '${vault.staticScore.toStringAsFixed(1)}/100',
                  vault.staticScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
                  isDark,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _buildVaultScoreChip(
                  'Dynamic',
                  '${vault.dynamicScore.toStringAsFixed(1)}/100',
                  vault.dynamicScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
                  isDark,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _buildVaultScoreChip(
                  'Threat',
                  vault.threatLevel,
                  isThreat ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
                  isDark,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),

          // Community intelligence
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: isDark ? Colors.black.withValues(alpha: 0.15) : const Color(0xFFF5F0FF),
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.people_rounded, size: 16, color: Colors.grey[600]),
                    const SizedBox(width: 6),
                    Text(
                      'Community Intelligence',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.bold,
                        color: isDark ? Colors.white70 : Colors.black87,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                _buildCommunityRow(Icons.bar_chart_rounded, 'Scanned by ${vault.scanCount} users', isDark),
                _buildCommunityRow(Icons.access_time_rounded, 'Last verified: $timeAgo', isDark),
                _buildCommunityRow(
                  vault.llmAnalysis.isNotEmpty ? Icons.smart_toy_rounded : Icons.smart_toy_outlined,
                  vault.llmAnalysis.isNotEmpty ? 'Lab Blueprint: Available' : 'Lab Blueprint: Not available',
                  isDark,
                ),
                _buildCommunityRow(Icons.security_rounded, 'Engine v${vault.engineVersion}', isDark),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Action buttons
          SizedBox(
            width: double.infinity,
            child: ElevatedButton.icon(
              onPressed: _useCachedResults,
              icon: const Icon(Icons.bolt_rounded, size: 20),
              label: const Text('VIEW CACHED RESULTS', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 14)),
              style: ElevatedButton.styleFrom(
                backgroundColor: const Color(0xFF4CAF50),
                foregroundColor: Colors.white,
                padding: const EdgeInsets.symmetric(vertical: 16),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                elevation: 4,
              ),
            ),
          ),
          const SizedBox(height: 6),
          Text(
            'Instant • Full Report • Lab Ready',
            style: TextStyle(fontSize: 10, color: Colors.grey[500]),
          ),
          const SizedBox(height: 14),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: () => _forceFreshScan(s),
              icon: const Icon(Icons.refresh_rounded, size: 18),
              label: const Text('SCAN FRESH', style: TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
              style: OutlinedButton.styleFrom(
                foregroundColor: const Color(0xFF9C27B0),
                side: const BorderSide(color: Color(0xFF9C27B0), width: 1.5),
                padding: const EdgeInsets.symmetric(vertical: 14),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
              ),
            ),
          ),
          const SizedBox(height: 4),
          Text(
            'Re-analyze with latest engines (~3-5 min)',
            style: TextStyle(fontSize: 10, color: Colors.grey[500]),
          ),
        ],
      ),
    );
  }

  Widget _buildVaultScoreChip(String label, String value, Color color, bool isDark) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 8),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withValues(alpha: 0.2)),
      ),
      child: Column(
        children: [
          Text(label, style: TextStyle(fontSize: 10, fontWeight: FontWeight.w600, color: Colors.grey[600])),
          const SizedBox(height: 4),
          Text(
            value,
            style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: color),
          ),
        ],
      ),
    );
  }

  Widget _buildCommunityRow(IconData icon, String text, bool isDark) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        children: [
          Icon(icon, size: 14, color: const Color(0xFF9C27B0).withValues(alpha: 0.7)),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: TextStyle(fontSize: 12, color: isDark ? Colors.white60 : Colors.grey[700]),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildErrorCard(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: Colors.redAccent.withValues(alpha: 0.3)),
      ),
      child: Column(
        children: [
          const Icon(Icons.error_outline_rounded, color: Colors.redAccent, size: 40),
          const SizedBox(height: 12),
          Text(
            'Scan Failed',
            style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
          ),
          const SizedBox(height: 8),
          Text(
            _errorMessage ?? 'An unknown error occurred',
            textAlign: TextAlign.center,
            style: const TextStyle(fontSize: 12, color: Colors.grey, height: 1.4),
          ),
          const SizedBox(height: 16),
          TextButton(
            onPressed: () => setState(() => _errorMessage = null),
            child: const Text('DISMISS', style: TextStyle(color: Colors.redAccent, fontWeight: FontWeight.bold)),
          ),
        ],
      ),
    );
  }

  Widget _buildReportModal(bool isDark, S s) {
    final result = _scanResult;
    final bool isThreat = result != null && result.isThreat;
    final Color statusColor = isThreat ? const Color(0xFFF44336) : const Color(0xFF4CAF50);
    final IconData statusIcon = isThreat ? Icons.gpp_maybe_rounded : Icons.verified_user_rounded;

    return Container(
      color: Colors.black87,
      width: double.infinity,
      height: double.infinity,
      child: Center(
        child: EntranceFader(
          offset: const Offset(0, 50),
          child: Container(
            margin: const EdgeInsets.symmetric(horizontal: 24),
            padding: const EdgeInsets.all(28),
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF12151C) : Colors.white,
              borderRadius: BorderRadius.circular(35),
              boxShadow: [BoxShadow(color: Colors.black54, blurRadius: 20)],
            ),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: statusColor.withValues(alpha: 0.1),
                      shape: BoxShape.circle,
                    ),
                    child: Icon(statusIcon, color: statusColor, size: 48),
                  ),
                  const SizedBox(height: 25),
                  Text(
                    isThreat ? 'Threat Detected!' : s.scanResultClean,
                    style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                  ),
                  const SizedBox(height: 12),
                  Text(
                    isThreat
                        ? 'This APK shows signs of malicious behavior. Immediate removal recommended.'
                        : s.noMaliciousSigs,
                    textAlign: TextAlign.center,
                    style: const TextStyle(color: Colors.grey, fontSize: 14, height: 1.4),
                  ),
                  const SizedBox(height: 30),
                  const Divider(),
                  const SizedBox(height: 10),
                  // Real scores from backend
                  _buildReportItem(
                    s.staticAnalysis,
                    result != null ? '${result.staticScore.toStringAsFixed(1)}/100' : '-- /100',
                    Icons.check_circle_outline,
                    result != null && result.staticScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
                  ),
                  _buildReportItem(
                    s.dynamicAnalysis,
                    result != null ? '${result.dynamicScore.toStringAsFixed(1)}/100' : '-- /100',
                    Icons.check_circle_outline,
                    result != null && result.dynamicScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
                  ),
                  _buildReportItem(
                    s.permissions,
                    result != null ? '${result.permissions.length} found' : '0',
                    Icons.info_outline,
                    const Color(0xFF3FA9F5),
                  ),
                  if (result != null && result.timings.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    const Divider(),
                    const SizedBox(height: 5),
                    _buildReportItem(
                      'Total Time',
                      '${result.timings['total_sec'] ?? '—'}s',
                      Icons.timer_outlined,
                      Colors.grey,
                    ),
                  ],
                  const SizedBox(height: 35),
                  SizedBox(
                    width: double.infinity,
                    child: ElevatedButton(
                      onPressed: () => setState(() => _showReport = false),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: statusColor,
                        foregroundColor: Colors.white,
                        padding: const EdgeInsets.symmetric(vertical: 18),
                        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
                        elevation: 5,
                      ),
                      child: Text(s.done, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16, letterSpacing: 1)),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildReportItem(String label, String value, IconData icon, Color color) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Row(
        children: [
          Icon(icon, size: 20, color: color),
          const SizedBox(width: 12),
          Text(label, style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 14)),
          const Spacer(),
          Text(value, style: TextStyle(fontWeight: FontWeight.bold, color: color, fontSize: 14)),
        ],
      ),
    );
  }

  Widget _buildDropApkCard(bool isDark, S s) {
    final primaryColor = Theme.of(context).primaryColor;
    
    return AnimatedContainer(
      duration: const Duration(milliseconds: 500),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(vertical: 40, horizontal: 30),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(30),
        boxShadow: [
          BoxShadow(
            color: _isScanning 
              ? primaryColor.withValues(alpha: 0.2) 
              : const Color(0xFF3FA9F5).withValues(alpha: 0.1), 
            blurRadius: 30, 
            offset: const Offset(0, 15)
          ),
          BoxShadow(color: Colors.black.withValues(alpha: 0.05), blurRadius: 10, offset: const Offset(0, 5)),
        ],
        border: Border.all(
          color: _isScanning ? primaryColor.withValues(alpha: 0.5) : (isDark ? Colors.white.withValues(alpha: 0.05) : Colors.white), 
          width: 1.5
        ),
      ),
      child: Column(
        children: _isScanning 
          ? [
              AnimatedBuilder(
                animation: Listenable.merge([_scanSpinController, _scanPulseController]),
                builder: (context, child) {
                  final pulse = _scanPulseController.value;
                  final spin = _scanSpinController.value;
                  return Stack(
                    alignment: Alignment.center,
                    children: [
                      // Outer radiating glowing rings
                      Container(
                        width: 130 + (pulse * 20),
                        height: 130 + (pulse * 20),
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          border: Border.all(color: primaryColor.withValues(alpha: 0.1 * (1 - pulse)), width: 2),
                        ),
                      ),
                      Container(
                        width: 110 + (pulse * 15),
                        height: 110 + (pulse * 15),
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          border: Border.all(color: primaryColor.withValues(alpha: 0.2 * (1 - pulse)), width: 3),
                        ),
                      ),
                      // The radar sweep
                      Transform.rotate(
                        angle: spin * 2 * math.pi,
                        child: Container(
                          width: 90, height: 90,
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            gradient: SweepGradient(
                              colors: [Colors.transparent, primaryColor.withValues(alpha: 0.8)],
                              stops: const [0.5, 1.0],
                            ),
                          ),
                        ),
                      ),
                      // Inner glowing core
                      Container(
                        width: 80, height: 80,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: isDark ? const Color(0xFF12151C) : Colors.white,
                          border: Border.all(color: primaryColor.withValues(alpha: 0.4), width: 2),
                          boxShadow: [
                            BoxShadow(color: primaryColor.withValues(alpha: 0.3 * pulse), blurRadius: 25, spreadRadius: 5)
                          ],
                        ),
                      ),
                      // Scanning Shield Icon
                      Container(
                        padding: const EdgeInsets.all(16),
                        decoration: BoxDecoration(
                          color: primaryColor.withValues(alpha: 0.15 + pulse * 0.1),
                          shape: BoxShape.circle,
                        ),
                        child: Icon(Icons.shield_rounded, color: primaryColor, size: 38),
                      ),
                      // Horizontal scanning laser moving up and down over the shield
                      Positioned(
                        top: 25 + (math.sin(spin * 2 * math.pi) * 35 + 35),
                        child: Container(
                          width: 60, height: 2,
                          decoration: BoxDecoration(
                            color: const Color(0xFF00E5FF),
                            boxShadow: [BoxShadow(color: const Color(0xFF00E5FF).withValues(alpha: 0.8), blurRadius: 8, spreadRadius: 2)],
                          ),
                        ),
                      ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 14),
              Text(
                _scanningFileName ?? "",
                style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              const SizedBox(height: 12),
              ClipRRect(
                borderRadius: BorderRadius.circular(10),
                child: LinearProgressIndicator(
                  value: _scanProgress > 0 ? _scanProgress : null,
                  minHeight: 5,
                  backgroundColor: primaryColor.withValues(alpha: 0.1),
                  valueColor: AlwaysStoppedAnimation<Color>(primaryColor),
                ),
              ),
              const SizedBox(height: 10),
              Text(
                _currentStatus,
                style: TextStyle(fontSize: 11, color: isDark ? Colors.white70 : Colors.grey[700], fontWeight: FontWeight.w500),
                textAlign: TextAlign.center,
              ),
              if (_queueTaskId != null) ...[
                const SizedBox(height: 16),
                TextButton.icon(
                  onPressed: () async {
                    if (_queueTaskId != null) {
                      await ApiService.cancelQueueTask(_queueTaskId!);
                      if (!mounted) return;
                      setState(() {
                        _isScanning = false;
                        _errorMessage = 'Scan cancelled by user.';
                        _queueTaskId = null;
                        _queuePosition = null;
                      });
                    }
                  },
                  icon: const Icon(Icons.cancel_rounded, size: 16, color: Color(0xFFF44336)),
                  label: const Text('Cancel Scan', style: TextStyle(color: Color(0xFFF44336), fontSize: 12)),
                  style: TextButton.styleFrom(
                    backgroundColor: const Color(0xFFF44336).withValues(alpha: 0.1),
                    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                  ),
                ),
              ],
            ]
          : [
              Container(
                padding: const EdgeInsets.all(18),
                decoration: BoxDecoration(
                  color: const Color(0xFF4CAF50).withValues(alpha: 0.1),
                  shape: BoxShape.circle,
                ),
                child: const Icon(Icons.cloud_upload_rounded, color: Color(0xFF4CAF50), size: 54),
              ),
              const SizedBox(height: 25),
              Text(
                s.dropApk,
                style: TextStyle(fontSize: 26, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
              ),
              const SizedBox(height: 10),
              Text(
                s.selectSource,
                style: TextStyle(fontSize: 14, color: isDark ? Colors.white60 : const Color(0xFF757575), fontWeight: FontWeight.w500),
                textAlign: TextAlign.center,
              ),
            ],
      ),
    );
  }

  void _showUploadBottomSheet(BuildContext context, bool isDark, S s) {
    showModalBottomSheet(
      context: context,
      backgroundColor: Colors.transparent,
      isScrollControlled: true,
      builder: (context) {
        return Container(
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 25),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(35)),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 50, height: 5,
                decoration: BoxDecoration(color: Colors.grey.withValues(alpha: 0.2), borderRadius: BorderRadius.circular(10)),
              ),
              const SizedBox(height: 25),
              Text(
                s.uploadSource,
                style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
              ),
              const SizedBox(height: 25),
              _buildBottomSheetItem(s.internalStorage, s.browseFiles, Icons.folder_rounded, const Color(0xFF3FA9F5), 'file', isDark, s),
              _buildBottomSheetItem(s.recentFiles, s.prevAccessed, Icons.access_time_filled_rounded, const Color(0xFFFF9933), 'recent', isDark, s),
              _buildBottomSheetItem(s.otherApps, s.importApps, Icons.apps_rounded, const Color(0xFF9C27B0), 'share', isDark, s),
              const SizedBox(height: 15),
            ],
          ),
        );
      },
    );
  }

  Widget _buildBottomSheetItem(String title, String subtitle, IconData icon, Color color, String source, bool isDark, S s) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 15),
      child: ResponsiveButton(
        onTap: () => _handleApkSelection(context, source, s),
        child: Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: isDark ? Colors.black.withValues(alpha: 0.2) : const Color(0xFFF8FAFF),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: isDark ? Colors.white.withValues(alpha: 0.05) : Colors.white, width: 1),
          ),
          child: Row(
            children: [
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(color: color.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(14)),
                child: Icon(icon, color: color, size: 24),
              ),
              const SizedBox(width: 18),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title, style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
                    const SizedBox(height: 2),
                    Text(subtitle, style: TextStyle(fontSize: 12, color: isDark ? Colors.white54 : const Color(0xFF757575))),
                  ],
                ),
              ),
              const Icon(Icons.chevron_right_rounded, color: Colors.grey, size: 22),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildScanResults(bool isDark, S s) {
    final result = _scanResult;
    return Row(
      children: [
        Expanded(child: _buildScoreCard(
          s.staticScore,
          result != null ? "${result.staticScore.toStringAsFixed(1)} /100" : "-- /100",
          Icons.psychology_rounded,
          result != null && result.staticScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF3FA9F5),
          isDark,
        )),
        const SizedBox(width: 15),
        Expanded(child: _buildScoreCard(
          s.dynamicScore,
          result != null ? "${result.dynamicScore.toStringAsFixed(1)} /100" : "-- /100",
          Icons.biotech_rounded,
          result != null && result.dynamicScore >= 50 ? const Color(0xFFF44336) : const Color(0xFF4CAF50),
          isDark,
        )),
      ],
    );
  }

  Widget _buildScoreCard(String title, String score, IconData icon, Color color, bool isDark) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 15, offset: const Offset(0, 8)),
        ],
        border: Border.all(color: isDark ? Colors.white.withValues(alpha: 0.05) : Colors.transparent),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: color.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(14)),
            child: Icon(icon, color: color, size: 26),
          ),
          const SizedBox(height: 18),
          Text(title, style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: isDark ? Colors.white60 : const Color(0xFF757575))),
          const SizedBox(height: 4),
          Text(score, style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
        ],
      ),
    );
  }

  Widget _buildScanHistoryButton(S s) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(vertical: 18),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: const Color(0xFF4CAF50).withValues(alpha: 0.3), width: 1.5),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          const Icon(Icons.history_rounded, color: Color(0xFF4CAF50), size: 22),
          const SizedBox(width: 12),
          Text(s.viewScanHistory, style: const TextStyle(color: Color(0xFF4CAF50), fontWeight: FontWeight.bold, fontSize: 16)),
        ],
      ),
    );
  }

  Future<void> _requestAllPermissions(BuildContext context) async {
    if (Platform.isAndroid) {
      await Permission.manageExternalStorage.request();
    }
    await [Permission.storage, Permission.camera, Permission.microphone].request();
  }

  Future<void> _handleApkSelection(BuildContext context, String source, S s) async {
    Navigator.pop(context);
    await _requestAllPermissions(context);
    if (!context.mounted) return;

    try {
      FilePickerResult? result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['apk'],
      );

      if (result != null && result.files.single.path != null) {
        String filePath = result.files.single.path!;
        String fileName = result.files.single.name;
        int fileSize = result.files.single.size;
        if (!context.mounted) return;

        // === HASH VAULT CHECK ===
        setState(() {
          _isHashing = true;
          _scanningFileName = fileName;
          _currentStatus = 'Computing SHA-256 fingerprint...';
          _pendingApkPath = filePath;
          _pendingApkSize = fileSize;
          _errorMessage = null;
          _scanResult = null;
          _showReport = false;
          _showVaultCard = false;
          _vaultEntry = null;
        });

        // Compute SHA-256 hash
        final hash = await HashService.computeHash(filePath);
        _currentApkHash = hash;

        if (!mounted) return;
        setState(() => _currentStatus = 'Checking APK Vault...');

        // Check vault for cached results
        final vaultEntry = await HashService.lookupHash(hash);

        if (!mounted) return;

        if (vaultEntry != null) {
          // Hash found! Show decision card
          setState(() {
            _isHashing = false;
            _showVaultCard = true;
            _vaultEntry = vaultEntry;
          });
        } else {
          // New APK — proceed directly to scan
          setState(() {
            _isHashing = false;
            _showVaultCard = false;
          });
          _startQuickScan(filePath, fileName, s, apkHash: hash, apkSize: fileSize);
        }
      }
    } catch (e) {
      if (!context.mounted) return;
      setState(() => _isHashing = false);
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("${s.saveFailed} $e")));
    }
  }

  /// Use cached results from the vault (user chose "View Cached Results").
  void _useCachedResults() {
    if (_vaultEntry == null) return;
    final result = _vaultEntry!.toScanResult();

    // Record the vault hit (increments scan_count)
    if (_currentApkHash != null) {
      HashService.recordVaultHit(_currentApkHash!);
    }

    // Save to user's personal history
    ScanHistoryService.saveScanResult(result);

    setState(() {
      _showVaultCard = false;
      _scanResult = result;
      _showReport = true;
    });
  }

  /// Force a fresh scan (user chose "Scan Fresh" on the vault card).
  void _forceFreshScan(S s) {
    if (_pendingApkPath == null || _scanningFileName == null) return;
    setState(() => _showVaultCard = false);
    _startQuickScan(_pendingApkPath!, _scanningFileName!, s, apkHash: _currentApkHash, apkSize: _pendingApkSize);
  }

  /// Connects to the Flask backend for a quick static+dynamic scan.
  void _startQuickScan(String filePath, String fileName, S s, {String? apkHash, int? apkSize}) async {
    // Reset state
    setState(() {
      _isScanning = true;
      _scanningFileName = fileName;
      _scanProgress = 0.0;
      _currentStatus = s.scanStatusConn;
      _scanResult = null;
      _errorMessage = null;
      _showVaultCard = false;
    });

    try {
      final result = await ApiService.scanQuick(
        filePath,
        onProgress: (progress, status) {
          if (!mounted) return;
          setState(() {
            _scanProgress = progress;
            _currentStatus = status;
          });
        },
        onQueueTaskId: (taskId) {
          if (!mounted) return;
          setState(() => _queueTaskId = taskId);
        },
        onQueue: (pos, waitSec, msg) {
          if (!mounted) return;
          setState(() {
            _queuePosition = pos;
            _currentStatus = msg;
          });
        },
      );

      if (!mounted) return;

      // Save to user's personal history
      final finalResult = apkHash != null ? result.copyWith(apkHash: apkHash) : result;
      await ScanHistoryService.saveScanResult(finalResult);

      // Save to global Hash Vault
      if (apkHash != null) {
        await HashService.saveToVault(
          sha256Hash: apkHash,
          result: finalResult,
          fileSizeBytes: apkSize,
        );
      }

      setState(() {
        _scanResult = finalResult;
        _isScanning = false;
        _showReport = true;
      });

    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isScanning = false;
        _errorMessage = e.toString().replaceFirst('Exception: ', '');
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Scan failed: ${e.toString().replaceFirst("Exception: ", "")}'),
            backgroundColor: Colors.redAccent,
            behavior: SnackBarBehavior.floating,
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
          ),
        );
      }
    }
  }
}

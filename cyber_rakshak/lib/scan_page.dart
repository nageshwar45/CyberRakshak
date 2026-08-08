import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import 'package:permission_handler/permission_handler.dart';
import 'dart:io';
import 'history_page.dart';
import 'utils.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';
import 'api_service.dart';
import 'scan_history_service.dart';

class ScanPage extends StatefulWidget {
  const ScanPage({super.key});

  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> {
  bool _isScanning = false;
  String? _scanningFileName;
  double _scanProgress = 0.0;
  bool _showReport = false;
  String _currentStatus = "";

  // Real scan results from the backend
  ScanResult? _scanResult;
  String _llmStreamText = '';
  String? _errorMessage;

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
                  // Show LLM Analysis section if we have results
                  if (_scanResult != null && _scanResult!.llmAnalysis.isNotEmpty) ...[
                    const SizedBox(height: 25),
                    EntranceFader(
                      delay: const Duration(milliseconds: 600),
                      child: _buildLlmAnalysisCard(isDark, s),
                    ),
                  ],
                  // Show streaming LLM text during scan
                  if (_isScanning && _llmStreamText.isNotEmpty) ...[
                    const SizedBox(height: 25),
                    _buildLlmStreamingCard(isDark),
                  ],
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

  Widget _buildLlmStreamingCard(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: Colors.blueAccent.withValues(alpha: 0.2)),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 15, offset: const Offset(0, 8)),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.auto_awesome_rounded, color: Colors.blueAccent, size: 20),
              const SizedBox(width: 8),
              Text(
                'AI Analysis (Live)',
                style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
              ),
              const Spacer(),
              SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.blueAccent.withValues(alpha: 0.5))),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            _llmStreamText,
            style: TextStyle(
              fontSize: 12,
              height: 1.5,
              color: isDark ? Colors.white70 : Colors.black87,
              fontFamily: 'monospace',
            ),
            maxLines: 15,
            overflow: TextOverflow.fade,
          ),
        ],
      ),
    );
  }

  Widget _buildLlmAnalysisCard(bool isDark, S s) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: Colors.blueAccent.withValues(alpha: 0.15)),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 15, offset: const Offset(0, 8)),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: Colors.blueAccent.withValues(alpha: 0.1),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: const Icon(Icons.psychology_rounded, color: Colors.blueAccent, size: 20),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'AI Threat Intelligence',
                      style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                    ),
                    Text(
                      'Powered by LLM Analysis',
                      style: TextStyle(fontSize: 10, color: Colors.grey[600]),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: isDark ? Colors.black.withValues(alpha: 0.2) : const Color(0xFFF8FAFF),
              borderRadius: BorderRadius.circular(16),
            ),
            child: SelectableText(
              _scanResult!.llmAnalysis,
              style: TextStyle(
                fontSize: 12,
                height: 1.6,
                color: isDark ? Colors.white70 : Colors.black87,
                fontFamily: 'monospace',
              ),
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
              const Icon(Icons.insert_drive_file_rounded, color: Colors.grey, size: 40),
              const SizedBox(height: 15),
              Text(
                _scanningFileName ?? "",
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              const SizedBox(height: 15),
              ClipRRect(
                borderRadius: BorderRadius.circular(10),
                child: LinearProgressIndicator(
                  value: _scanProgress,
                  minHeight: 8,
                  backgroundColor: primaryColor.withValues(alpha: 0.1),
                  valueColor: AlwaysStoppedAnimation<Color>(primaryColor),
                ),
              ),
              const SizedBox(height: 15),
              Text(
                _currentStatus,
                style: TextStyle(fontSize: 12, color: isDark ? Colors.white70 : Colors.grey[700], fontWeight: FontWeight.w500),
                textAlign: TextAlign.center,
              ),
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
        if (!context.mounted) return;
        _startRealScan(filePath, fileName, s);
      }
    } catch (e) {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("${s.saveFailed} $e")));
    }
  }

  /// Connects to the Flask backend via SSE streaming for real APK analysis.
  void _startRealScan(String filePath, String fileName, S s) async {
    // Reset state
    setState(() {
      _isScanning = true;
      _scanningFileName = fileName;
      _scanProgress = 0.0;
      _currentStatus = s.scanStatusConn;
      _scanResult = null;
      _llmStreamText = '';
      _errorMessage = null;
    });

    try {
      final result = await ApiService.scanApkStream(
        filePath: filePath,
        onProgress: (progress, status) {
          if (!mounted) return;
          setState(() {
            _scanProgress = progress;
            _currentStatus = status;
          });
        },
        onPhase: (phase, message) {
          if (!mounted) return;
          setState(() => _currentStatus = message);
        },
        onBrain1: (staticScore, permissions, timeSec) {
          if (!mounted) return;
          setState(() {
            _scanResult = ScanResult(
              filename: fileName,
              staticScore: staticScore,
              dynamicScore: _scanResult?.dynamicScore ?? 0,
              permissions: permissions,
              llmAnalysis: _scanResult?.llmAnalysis ?? '',
            );
          });
        },
        onBrain2: (dynamicScore, timeSec) {
          if (!mounted) return;
          setState(() {
            _scanResult = ScanResult(
              filename: fileName,
              staticScore: _scanResult?.staticScore ?? 0,
              dynamicScore: dynamicScore,
              permissions: _scanResult?.permissions ?? [],
              llmAnalysis: _scanResult?.llmAnalysis ?? '',
            );
          });
        },
        onBrain3Context: (blueprint, prompt, timeSec, error) {
          if (!mounted) return;
          if (error != null) {
            setState(() => _currentStatus = 'LLM extraction issue: $error');
          }
        },
        onLlmToken: (token) {
          if (!mounted) return;
          setState(() => _llmStreamText += token);
        },
        onDone: (filename, timings) {
          // Final result assembly is handled below
        },
        onError: (message) {
          if (!mounted) return;
          setState(() {
            _errorMessage = message;
            _isScanning = false;
          });
        },
      );

      if (!mounted) return;

      // Save to history
      await ScanHistoryService.saveScanResult(result);

      setState(() {
        _scanResult = result;
        _isScanning = false;
        _showReport = true;
        _llmStreamText = '';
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

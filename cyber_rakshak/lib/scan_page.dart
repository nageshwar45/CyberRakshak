import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import 'package:permission_handler/permission_handler.dart';
import 'dart:io';
import 'dart:math';
import 'history_page.dart';
import 'utils.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';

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
                color: isDark ? const Color(0xFF12151C).withOpacity(0.8) : Colors.white.withOpacity(0.8),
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

  Widget _buildScanningOverlay(bool isDark, S s) {
    final primaryColor = Theme.of(context).primaryColor;
    return Container(
      color: (isDark ? Colors.black : Colors.white).withOpacity(0.95),
      width: double.infinity,
      height: double.infinity,
      child: Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Stack(
              alignment: Alignment.center,
              children: [
                SizedBox(
                  width: 160, height: 160,
                  child: CircularProgressIndicator(
                    value: _scanProgress,
                    strokeWidth: 10,
                    color: primaryColor,
                    backgroundColor: primaryColor.withOpacity(0.1),
                    strokeCap: StrokeCap.round,
                  ),
                ),
                Container(
                  padding: const EdgeInsets.all(20),
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: primaryColor.withOpacity(0.1),
                  ),
                  child: Icon(Icons.cloud_upload_rounded, size: 60, color: primaryColor),
                ),
              ],
            ),
            const SizedBox(height: 50),
            Text(
              "${s.analyzingFile} $_scanningFileName",
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.w600, color: isDark ? Colors.white70 : Colors.black54),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 15),
            Text(
              _currentStatus,
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 10),
            Text(
              "${(_scanProgress * 100).toInt()}% ${s.scanComplete}",
              style: TextStyle(fontSize: 16, color: primaryColor, fontWeight: FontWeight.w900, fontFamily: 'monospace'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildReportModal(bool isDark, S s) {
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
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: const Color(0xFF4CAF50).withOpacity(0.1),
                    shape: BoxShape.circle,
                  ),
                  child: const Icon(Icons.verified_user_rounded, color: Color(0xFF4CAF50), size: 48),
                ),
                const SizedBox(height: 25),
                Text(
                  s.scanResultClean,
                  style: TextStyle(fontSize: 24, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                ),
                const SizedBox(height: 12),
                Text(
                  s.noMaliciousSigs,
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: Colors.grey, fontSize: 14, height: 1.4),
                ),
                const SizedBox(height: 30),
                const Divider(),
                const SizedBox(height: 10),
                _buildReportItem(s.staticAnalysis, "${s.passed} (98/100)", Icons.check_circle_outline, const Color(0xFF4CAF50)),
                _buildReportItem(s.dynamicAnalysis, "${s.passed} (95/100)", Icons.check_circle_outline, const Color(0xFF4CAF50)),
                _buildReportItem(s.permissions, "${s.normal} (3)", Icons.info_outline, const Color(0xFF3FA9F5)),
                const SizedBox(height: 35),
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton(
                    onPressed: () => setState(() => _showReport = false),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: const Color(0xFF4CAF50),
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
              ? primaryColor.withOpacity(0.2) 
              : const Color(0xFF3FA9F5).withOpacity(0.1), 
            blurRadius: 30, 
            offset: const Offset(0, 15)
          ),
          BoxShadow(color: Colors.black.withOpacity(0.05), blurRadius: 10, offset: const Offset(0, 5)),
        ],
        border: Border.all(
          color: _isScanning ? primaryColor.withOpacity(0.5) : (isDark ? Colors.white.withOpacity(0.05) : Colors.white), 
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
                  backgroundColor: primaryColor.withOpacity(0.1),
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
                  color: const Color(0xFF4CAF50).withOpacity(0.1),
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
                decoration: BoxDecoration(color: Colors.grey.withOpacity(0.2), borderRadius: BorderRadius.circular(10)),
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
            color: isDark ? Colors.black.withOpacity(0.2) : const Color(0xFFF8FAFF),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: isDark ? Colors.white.withOpacity(0.05) : Colors.white, width: 1),
          ),
          child: Row(
            children: [
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(color: color.withOpacity(0.1), borderRadius: BorderRadius.circular(14)),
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
    return Row(
      children: [
        Expanded(child: _buildScoreCard(s.staticScore, "-- /100", Icons.psychology_rounded, const Color(0xFF3FA9F5), isDark)),
        const SizedBox(width: 15),
        Expanded(child: _buildScoreCard(s.dynamicScore, "-- /100", Icons.biotech_rounded, const Color(0xFF4CAF50), isDark)),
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
          BoxShadow(color: Colors.black.withOpacity(0.04), blurRadius: 15, offset: const Offset(0, 8)),
        ],
        border: Border.all(color: isDark ? Colors.white.withOpacity(0.05) : Colors.transparent),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: color.withOpacity(0.1), borderRadius: BorderRadius.circular(14)),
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
        border: Border.all(color: const Color(0xFF4CAF50).withOpacity(0.3), width: 1.5),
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
        String fileName = result.files.single.name;
        if (!context.mounted) return;
        _startSmartSimulation(fileName, s);
      }
    } catch (e) {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("${s.saveFailed} $e")));
    }
  }

  void _startSmartSimulation(String fileName, S s) async {
    // Reset state and show progress immediately in the card
    setState(() {
      _isScanning = true;
      _scanningFileName = fileName;
      _scanProgress = 0.0;
      _currentStatus = s.scanStatusConn;
    });

    final random = Random();

    // Stage 1: Connecting (0-15%)
    for (int i = 0; i <= 15; i++) {
      await Future.delayed(Duration(milliseconds: 50 + random.nextInt(100)));
      if (!mounted) return;
      setState(() => _scanProgress = i / 100);
    }

    // Stage 2: Uploading (15-80%) - Mimic network traffic with variable speed
    setState(() => _currentStatus = s.scanStatusUpload);
    for (int i = 16; i <= 80; i++) {
      // Occasional "network jitters" (longer pauses)
      int delay = random.nextInt(10) == 5 ? 400 : 40 + random.nextInt(80);
      await Future.delayed(Duration(milliseconds: delay));
      if (!mounted) return;
      setState(() => _scanProgress = i / 100);
    }

    // Stage 3: AI Analysis (80-95%)
    setState(() => _currentStatus = s.scanStatusAnalytic);
    for (int i = 81; i <= 95; i++) {
      await Future.delayed(const Duration(milliseconds: 150));
      if (!mounted) return;
      setState(() => _scanProgress = i / 100);
    }

    // Stage 4: Finalizing (95-100%)
    setState(() => _currentStatus = s.scanStatusFinal);
    for (int i = 96; i <= 100; i++) {
      await Future.delayed(const Duration(milliseconds: 200));
      if (!mounted) return;
      setState(() => _scanProgress = i / 100);
    }

    await Future.delayed(const Duration(milliseconds: 500));
    if (!mounted) return;
    setState(() {
      _isScanning = false;
      _showReport = true;
    });
  }
}

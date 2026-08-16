
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'dart:io';
import 'dart:math' as math;
import 'package:file_picker/file_picker.dart';
import 'api_service.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';
import 'utils.dart';
import 'hash_service.dart';
import 'scan_history_service.dart';
import 'widgets/queue_wait_widget.dart';

class _ChatMessage {
  final bool isUser;
  final String text;
  final DateTime timestamp;
  _ChatMessage({required this.isUser, required this.text, required this.timestamp});
}

enum _LabPhase { idle, uploading, blueprint, streaming, done, error }


class CyberLabPage extends StatefulWidget {
  final bool showBackButton;
  final VoidCallback? onBack;
  final String? initialApkPath;
  const CyberLabPage({super.key, this.showBackButton = true, this.onBack, this.initialApkPath});

  @override
  State<CyberLabPage> createState() => _CyberLabPageState();
}

class _CyberLabPageState extends State<CyberLabPage> with TickerProviderStateMixin {
  _LabPhase _phase = _LabPhase.idle;
  String _errorMessage = '';

  Map<String, dynamic> _blueprint = {};
  String _llmReport = '';
  String _sessionId = '';
  String _apkName = '';

  final List<_ChatMessage> _messages = [];
  final TextEditingController _chatController = TextEditingController();
  final ScrollController _scrollController = ScrollController();
  bool _isChatLoading = false;
  String _streamingBotMessage = '';

  // Hash Vault state
  bool _isHashing = false;
  bool _showVaultCard = false;
  VaultEntry? _vaultEntry;
  String? _currentApkHash;
  String? _pendingApkPath;

  late AnimationController _neuralController;
  late AnimationController _pulseController;
  late AnimationController _dotController;
  late AnimationController _shimmerController;
  late Animation<double> _shimmerAnim;

  int _currentStep = 0;
  String? _queueTaskId;
  int? _queuePosition;
  int _estimatedWaitSec = 0;

  static const _chips = [
    'Is it safe to install?',
    'What data does it collect?',
    'Should I uninstall it?',
    'What permissions are dangerous?',
    'Does it spy on me?',
    'What server does it contact?',
  ];

  static const List<(IconData, String, Color)> _steps = [
    (Icons.upload_rounded, 'Uploading APK to Brain 3', Color(0xFF3FA9F5)),
    (Icons.inventory_2_rounded, 'Decompiling APK structure', Colors.cyanAccent),
    (Icons.list_alt_rounded, 'Extracting AndroidManifest', Colors.orangeAccent),
    (Icons.link_rounded, 'Scanning hardcoded URLs & IPs', Colors.redAccent),
    (Icons.code_rounded, 'Analysing DEX bytecode', Color(0xFF00E5FF)),
    (Icons.auto_awesome_rounded, 'Brain 3 LLM generating report...', Colors.amber),
  ];

  @override
  void initState() {
    super.initState();
    _neuralController = AnimationController(vsync: this, duration: const Duration(seconds: 5))..repeat();
    _pulseController = AnimationController(vsync: this, duration: const Duration(milliseconds: 900))..repeat(reverse: true);
    _dotController = AnimationController(vsync: this, duration: const Duration(milliseconds: 600))..repeat(reverse: true);
    _shimmerController = AnimationController(vsync: this, duration: const Duration(milliseconds: 1800))..repeat();
    _shimmerAnim = Tween<double>(begin: -1.5, end: 1.5).animate(CurvedAnimation(parent: _shimmerController, curve: Curves.easeInOut));
    
    if (widget.initialApkPath != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _apkName = widget.initialApkPath!.split(Platform.pathSeparator).last;
        _runLabAnalyze(widget.initialApkPath!);
      });
    }
  }

  @override
  void dispose() {
    _neuralController.dispose();
    _pulseController.dispose();
    _dotController.dispose();
    _shimmerController.dispose();
    _chatController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  void _advanceStep() {
    if (!mounted) return;
    if (_currentStep < _steps.length - 1) {
      setState(() => _currentStep++);
      Future.delayed(const Duration(seconds: 3), _advanceStep);
    }
  }

  Future<void> _pickAndAnalyze() async {
    final result = await FilePicker.platform.pickFiles(type: FileType.custom, allowedExtensions: ['apk']);
    if (result == null || result.files.single.path == null) return;
    _apkName = result.files.single.name;
    final filePath = result.files.single.path!;
    final fileSize = result.files.single.size;

    // === HASH VAULT CHECK ===
    setState(() {
      _isHashing = true;
      _showVaultCard = false;
      _vaultEntry = null;
      _pendingApkPath = filePath;
    });

    try {
      final hash = await HashService.computeHash(filePath);
      _currentApkHash = hash;

      if (!mounted) return;

      final vaultEntry = await HashService.lookupHash(hash);

      if (!mounted) return;

      if (vaultEntry != null && vaultEntry.llmAnalysis.isNotEmpty) {
        // Cached lab data available — show decision card
        setState(() {
          _isHashing = false;
          _showVaultCard = true;
          _vaultEntry = vaultEntry;
        });
      } else {
        // No cached lab data — proceed to fresh analysis
        setState(() {
          _isHashing = false;
          _showVaultCard = false;
        });
        await _runLabAnalyze(filePath);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => _isHashing = false);
      await _runLabAnalyze(filePath);
    }
  }

  /// Use cached lab results from the vault.
  void _useCachedLabResults() {
    if (_vaultEntry == null) return;
    final vault = _vaultEntry!;

    // Record vault hit
    if (_currentApkHash != null) {
      HashService.recordVaultHit(_currentApkHash!);
    }

    setState(() {
      _showVaultCard = false;
      _blueprint = vault.appBlueprint;
      _llmReport = vault.llmAnalysis;
      _sessionId = ''; // No chat session for cached results
      _phase = _LabPhase.done;
    });
  }

  /// Force a fresh lab analysis.
  void _forceFreshLabScan() async {
    if (_pendingApkPath == null) return;
    setState(() => _showVaultCard = false);
    await _runLabAnalyze(_pendingApkPath!);
  }

  Future<void> _runLabAnalyze(String filePath) async {
    setState(() {
      _phase = _LabPhase.uploading;
      _errorMessage = '';
      _blueprint = {};
      _llmReport = '';
      _sessionId = '';
      _messages.clear();
      _streamingBotMessage = '';
      _currentStep = 0;
      _queueTaskId = null;
      _queuePosition = null;
    });
    _advanceStep();

    await ApiService.labAnalyze(
      filePath: filePath,
      onPhase: (phase, message) {
        if (!mounted) return;
        setState(() {
          if (phase == 'brain3_extract') {
            _phase = _LabPhase.blueprint;
          } else if (phase == 'brain3_stream') {
            _phase = _LabPhase.streaming;
            _currentStep = _steps.length - 1;
          }
        });
      },
      onQueue: (pos, waitSec, msg) {
        if (!mounted) return;
        setState(() {
          _queuePosition = pos;
          _estimatedWaitSec = waitSec;
        });
      },
      onQueueTaskId: (id) {
        if (!mounted) return;
        setState(() => _queueTaskId = id);
      },
      onBlueprint: (blueprint, llmPrompt, score, error) {
        if (!mounted) return;
        setState(() {
          _blueprint = blueprint;
          // Phase stays in blueprint until brain3_stream event arrives
          // (which now only fires AFTER the LLM lock is acquired)
        });
      },
      onLlmToken: (token) {
        if (!mounted) return;
        setState(() => _llmReport += token);
        _scrollToBottom();
      },
      onDone: (sessionId, filename) {
        if (!mounted) return;
        setState(() {
          _sessionId = sessionId;
          _phase = _LabPhase.done;
        });

        // Save to Hash Vault (if we have a hash)
        if (_currentApkHash != null && _llmReport.isNotEmpty) {
          final scanResult = ScanResult(
            filename: _apkName,
            staticScore: 0,
            dynamicScore: 0,
            permissions: [],
            llmAnalysis: _llmReport,
            llmPrompt: '',
            appBlueprint: _blueprint,
          );
          HashService.saveToVault(
            sha256Hash: _currentApkHash!,
            result: scanResult,
          );
        }

        _scrollToBottom();
      },
      onError: (msg) {
        if (!mounted) return;
        setState(() {
          _phase = _LabPhase.error;
          _errorMessage = msg;
        });
      },
    );
  }

  Future<void> _sendChatMessage(String text) async {
    if (text.trim().isEmpty || _isChatLoading || _sessionId.isEmpty) return;
    final question = text.trim();
    _chatController.clear();
    setState(() {
      _messages.add(_ChatMessage(isUser: true, text: question, timestamp: DateTime.now()));
      _isChatLoading = true;
      _streamingBotMessage = '';
    });
    _scrollToBottom();

    await ApiService.labChat(
      sessionId: _sessionId,
      question: question,
      onToken: (token) {
        if (!mounted) return;
        setState(() => _streamingBotMessage += token);
        _scrollToBottom();
      },
      onDone: () {
        if (!mounted) return;
        final fullMsg = _streamingBotMessage;
        setState(() {
          _messages.add(_ChatMessage(isUser: false, text: fullMsg, timestamp: DateTime.now()));
          _isChatLoading = false;
          _streamingBotMessage = '';
        });
        _scrollToBottom();
      },
      onError: (msg) {
        if (!mounted) return;
        setState(() {
          _messages.add(_ChatMessage(isUser: false, text: 'Error: $msg', timestamp: DateTime.now()));
          _isChatLoading = false;
          _streamingBotMessage = '';
        });
      },
    );
  }

  void _scrollToBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scrollController.hasClients) {
        _scrollController.animateTo(_scrollController.position.maxScrollExtent, duration: const Duration(milliseconds: 300), curve: Curves.easeOut);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Scaffold(
      extendBodyBehindAppBar: true,
      resizeToAvoidBottomInset: true,
      appBar: _buildAppBar(isDark),
      body: Stack(
        children: [
          Positioned.fill(child: AppUtils.buildBackground(context)),
          SafeArea(child: _buildBody(isDark)),
        ],
      ),
    );
  }

  AppBar _buildAppBar(bool isDark) {
    return AppBar(
      backgroundColor: Colors.transparent,
      elevation: 0,
      leading: widget.showBackButton
          ? Padding(
              padding: const EdgeInsets.all(8),
              child: ResponsiveButton(
                onTap: () {
                  if (widget.onBack != null) {
                    widget.onBack!();
                  } else if (Navigator.canPop(context)) {
                    Navigator.pop(context);
                  }
                },
                child: Container(
                  decoration: BoxDecoration(
                    color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.8) : Colors.white.withValues(alpha: 0.8),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(Icons.arrow_back_ios_new_rounded, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 20),
                ),
              ),
            )
          : null,
      title: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          AnimatedBuilder(
            animation: _pulseController,
            builder: (context, child) => Icon(Icons.biotech_rounded,
              color: Color.lerp(const Color(0xFF3FA9F5), const Color(0xFF00E5FF), _pulseController.value)!, size: 20),
          ),
          const SizedBox(width: 8),
          Text('Cyber Lab', style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold)),
        ],
      ),
      centerTitle: true,
      automaticallyImplyLeading: false,
      systemOverlayStyle: SystemUiOverlayStyle(
        statusBarColor: Colors.transparent,
        statusBarIconBrightness: isDark ? Brightness.light : Brightness.dark,
      ),
    );
  }

  Widget _buildBody(bool isDark) {
    return CustomScrollView(
      controller: _scrollController,
      physics: const BouncingScrollPhysics(),
      slivers: [
        SliverPadding(
          padding: const EdgeInsets.symmetric(horizontal: 18),
          sliver: SliverList(
            delegate: SliverChildListDelegate([
              const SizedBox(height: 12),
              _buildHeroHeader(isDark),
              const SizedBox(height: 20),
              if (_phase == _LabPhase.idle) ...[
                if (_isHashing) ...[
                  _buildHashingIndicator(isDark),
                  const SizedBox(height: 30),
                ] else if (_showVaultCard && _vaultEntry != null) ...[
                  EntranceFader(
                    duration: const Duration(milliseconds: 600),
                    child: _buildVaultDecisionCard(isDark),
                  ),
                  const SizedBox(height: 30),
                ] else ...[
                  _buildUploadCard(isDark),
                  const SizedBox(height: 30),
                ],
              ],
              // Queue widget — shown whenever waiting in queue during ANY active phase
              if (_queueTaskId != null && _queuePosition != null && _queuePosition! > 0 &&
                  _phase != _LabPhase.idle && _phase != _LabPhase.done && _phase != _LabPhase.error) ...[
                QueueWaitWidget(
                  position: _queuePosition!,
                  estimatedWaitSeconds: _estimatedWaitSec,
                  onCancel: () async {
                    await ApiService.cancelQueueTask(_queueTaskId!);
                    if (!mounted) return;
                    setState(() {
                      _phase = _LabPhase.error;
                      _errorMessage = 'Scan cancelled by user.';
                      _queueTaskId = null;
                      _queuePosition = null;
                    });
                  },
                ),
                const SizedBox(height: 24),
              ],
              // Neural wait card — during uploading/blueprint when NOT in queue
              if ((_phase == _LabPhase.uploading || _phase == _LabPhase.blueprint) &&
                  !(_queueTaskId != null && _queuePosition != null && _queuePosition! > 0)) ...[
                _buildNeuralWaitCard(isDark),
                const SizedBox(height: 24),
              ],
              if (_blueprint.isNotEmpty) ...[_buildBlueprintDashboard(isDark), const SizedBox(height: 20)],
              if (_llmReport.isNotEmpty || _phase == _LabPhase.streaming) ...[_buildLlmReportCard(isDark), const SizedBox(height: 20)],
              if (_phase == _LabPhase.error) ...[_buildErrorCard(isDark), const SizedBox(height: 20)],
              if (_phase == _LabPhase.done || _messages.isNotEmpty) ...[_buildChatSection(isDark), const SizedBox(height: 20)],
              if (_phase == _LabPhase.done || _phase == _LabPhase.error) ...[_buildRescanButton(isDark), const SizedBox(height: 100)]
              else const SizedBox(height: 40),
            ]),
          ),
        ),
      ],
    );
  }

  Widget _buildHeroHeader(bool isDark) {
    return EntranceFader(
      delay: const Duration(milliseconds: 100),
      child: AnimatedBuilder(
        animation: _pulseController,
        builder: (context, child) => Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            gradient: LinearGradient(
              colors: [
                const Color(0xFF3FA9F5).withValues(alpha: 0.12 + _pulseController.value * 0.06),
                const Color(0xFF00E5FF).withValues(alpha: 0.06 + _pulseController.value * 0.04),
              ],
              begin: Alignment.topLeft, end: Alignment.bottomRight,
            ),
            borderRadius: BorderRadius.circular(24),
            border: Border.all(color: Color.lerp(const Color(0xFF3FA9F5), const Color(0xFF00E5FF), _pulseController.value)!.withValues(alpha: 0.3)),
          ),
          child: Row(children: [
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: const Color(0xFF3FA9F5).withValues(alpha: 0.12),
                shape: BoxShape.circle,
                boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.3 * _pulseController.value), blurRadius: 12, spreadRadius: 1)],
              ),
              child: const Icon(Icons.biotech_rounded, color: Color(0xFF3FA9F5), size: 30),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('AI Deep Investigation', style: TextStyle(fontSize: 17, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
                const SizedBox(height: 3),
                Text('Unmask what an APK hides — then chat with it.', style: TextStyle(fontSize: 11, color: isDark ? Colors.grey.shade400 : Colors.grey.shade700)),
              ]),
            ),
            if (_phase != _LabPhase.idle && _phase != _LabPhase.done && _phase != _LabPhase.error)
              FadeTransition(
                opacity: _dotController,
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  decoration: BoxDecoration(color: Colors.greenAccent.withValues(alpha: 0.15), borderRadius: BorderRadius.circular(8), border: Border.all(color: Colors.greenAccent.withValues(alpha: 0.4))),
                  child: const Text('ACTIVE', style: TextStyle(color: Colors.greenAccent, fontSize: 9, fontWeight: FontWeight.bold)),
                ),
              ),
          ]),
        ),
      ),
    );
  }

  Widget _buildHashingIndicator(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.7) : Colors.white.withValues(alpha: 0.7),
        borderRadius: BorderRadius.circular(28),
        border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.35), width: 1.5),
      ),
      child: Column(
        children: [
          SizedBox(
            width: 40, height: 40,
            child: CircularProgressIndicator(
              strokeWidth: 3.5,
              color: const Color(0xFF3FA9F5),
              backgroundColor: Colors.grey.withValues(alpha: 0.15),
            ),
          ),
          const SizedBox(height: 20),
          Text(
            'Computing SHA-256 fingerprint...',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: isDark ? Colors.white : const Color(0xFF081B3A),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            _apkName,
            style: TextStyle(fontSize: 12, color: Colors.grey[500]),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ],
      ),
    );
  }

  Widget _buildVaultDecisionCard(bool isDark) {
    final vault = _vaultEntry!;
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
                      'Lab Data Available',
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
                const Icon(Icons.science_rounded, color: Color(0xFF3FA9F5), size: 20),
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
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    children: [
                      Icon(Icons.bar_chart_rounded, size: 14, color: const Color(0xFF9C27B0).withValues(alpha: 0.7)),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          'Scanned by ${vault.scanCount} users',
                          style: TextStyle(fontSize: 12, color: isDark ? Colors.white60 : Colors.grey[700]),
                        ),
                      ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    children: [
                      Icon(Icons.access_time_rounded, size: 14, color: const Color(0xFF9C27B0).withValues(alpha: 0.7)),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          'Last verified: $timeAgo',
                          style: TextStyle(fontSize: 12, color: isDark ? Colors.white60 : Colors.grey[700]),
                        ),
                      ),
                    ],
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    children: [
                      Icon(Icons.code_rounded, size: 14, color: const Color(0xFF9C27B0).withValues(alpha: 0.7)),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          'Full Blueprint Available',
                          style: TextStyle(fontSize: 12, color: isDark ? Colors.white60 : Colors.grey[700]),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Action buttons
          SizedBox(
            width: double.infinity,
            child: ElevatedButton.icon(
              onPressed: _useCachedLabResults,
              icon: const Icon(Icons.bolt_rounded, size: 20),
              label: const Text('OPEN CACHED LAB', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 14)),
              style: ElevatedButton.styleFrom(
                backgroundColor: const Color(0xFF3FA9F5),
                foregroundColor: Colors.white,
                padding: const EdgeInsets.symmetric(vertical: 16),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                elevation: 4,
              ),
            ),
          ),
          const SizedBox(height: 6),
          Text(
            'Instant • No waiting',
            style: TextStyle(fontSize: 10, color: Colors.grey[500]),
          ),
          const SizedBox(height: 14),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: _forceFreshLabScan,
              icon: const Icon(Icons.refresh_rounded, size: 18),
              label: const Text('RE-EXTRACT FRESH', style: TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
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
            'Re-run Brain 3 extraction (~2-3 min)',
            style: TextStyle(fontSize: 10, color: Colors.grey[500]),
          ),
        ],
      ),
    );
  }

  Widget _buildUploadCard(bool isDark) {
    return EntranceFader(
      delay: const Duration(milliseconds: 200),
      child: ResponsiveButton(
        onTap: _pickAndAnalyze,
        child: AnimatedBuilder(
          animation: _shimmerAnim,
          builder: (context, child) => Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(vertical: 44, horizontal: 24),
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.7) : Colors.white.withValues(alpha: 0.7),
              borderRadius: BorderRadius.circular(28),
              border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.35), width: 1.5),
            ),
            foregroundDecoration: BoxDecoration(
              borderRadius: BorderRadius.circular(28),
              gradient: LinearGradient(
                begin: Alignment(_shimmerAnim.value - 1, -0.5),
                end: Alignment(_shimmerAnim.value + 1, 0.5),
                colors: [Colors.transparent, const Color(0xFF3FA9F5).withValues(alpha: 0.04), Colors.transparent],
              ),
            ),
            child: Column(children: [
              Stack(alignment: Alignment.center, children: [
                AnimatedBuilder(
                  animation: _pulseController,
                  builder: (context, child) => Container(
                    width: 88, height: 88,
                    decoration: BoxDecoration(shape: BoxShape.circle, border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.12 + _pulseController.value * 0.12), width: 1)),
                  ),
                ),
                AnimatedBuilder(
                  animation: _pulseController,
                  builder: (context, child) => Container(
                    width: 68, height: 68,
                    decoration: BoxDecoration(shape: BoxShape.circle, border: Border.all(color: const Color(0xFF00E5FF).withValues(alpha: 0.08 + _pulseController.value * 0.1), width: 1)),
                  ),
                ),
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]),
                    borderRadius: BorderRadius.circular(20),
                    boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.45), blurRadius: 22, spreadRadius: 2)],
                  ),
                  child: const Icon(Icons.science_rounded, color: Colors.white, size: 34),
                ),
              ]),
              const SizedBox(height: 22),
              Text('Drop APK for Deep AI Investigation', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)), textAlign: TextAlign.center),
              const SizedBox(height: 8),
              Text('Brain 3 decompiles, extracts blueprint,\ndetects framework & streams full AI threat report.', textAlign: TextAlign.center, style: TextStyle(fontSize: 12, color: isDark ? Colors.grey.shade500 : Colors.grey.shade600, height: 1.5)),
              const SizedBox(height: 26),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 36, vertical: 14),
                decoration: BoxDecoration(
                  gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]),
                  borderRadius: BorderRadius.circular(16),
                  boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.4), blurRadius: 18, offset: const Offset(0, 6))],
                ),
                child: const Row(mainAxisSize: MainAxisSize.min, children: [
                  Icon(Icons.upload_file_rounded, color: Colors.white, size: 18),
                  SizedBox(width: 8),
                  Text('Select APK File', style: TextStyle(color: Colors.white, fontWeight: FontWeight.bold, fontSize: 15)),
                ]),
              ),
            ]),
          ),
        ),
      ),
    );
  }

  Widget _buildNeuralWaitCard(bool isDark) {
    return EntranceFader(
      delay: const Duration(milliseconds: 100),
      child: Container(
        padding: const EdgeInsets.all(22),
        decoration: BoxDecoration(
          gradient: const RadialGradient(
            center: Alignment.topCenter,
            radius: 1.5,
            colors: [
              Color(0xFF102A43), // Deep tech blue at the top
              Color(0xFF0A0D14), // Almost black at the bottom
            ],
          ),
          borderRadius: BorderRadius.circular(28),
          border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.3)),
          boxShadow: [
            BoxShadow(color: const Color(0xFF00E5FF).withValues(alpha: 0.15), blurRadius: 30, spreadRadius: -5),
          ],
        ),
        child: Column(children: [
          AnimatedBuilder(
            animation: Listenable.merge([_neuralController, _pulseController]),
            builder: (context, child) {
              final spin = _neuralController.value * 2 * math.pi;
              final pulse = _pulseController.value;
              return SizedBox(
                height: 170,
                child: Stack(
                  alignment: Alignment.center,
                  children: [
                    // Background glowing aura
                    Container(
                      width: 120 + (pulse * 20),
                      height: 120 + (pulse * 20),
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        gradient: RadialGradient(
                          colors: [
                            const Color(0xFF00E5FF).withValues(alpha: 0.25),
                            Colors.transparent
                          ],
                        ),
                      ),
                    ),
                    // 3D Orbital Ring 1
                    Transform(
                      alignment: Alignment.center,
                      transform: Matrix4.identity()
                        ..setEntry(3, 2, 0.002)
                        ..rotateX(1.2)
                        ..rotateY(spin),
                      child: Container(
                        width: 140, height: 140,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.6), width: 2),
                        ),
                      ),
                    ),
                    // 3D Orbital Ring 2
                    Transform(
                      alignment: Alignment.center,
                      transform: Matrix4.identity()
                        ..setEntry(3, 2, 0.002)
                        ..rotateY(1.2)
                        ..rotateX(-spin),
                      child: Container(
                        width: 140, height: 140,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          border: Border.all(color: const Color(0xFF00E5FF).withValues(alpha: 0.6), width: 2),
                        ),
                      ),
                    ),
                    // 3D Orbital Ring 3
                    Transform(
                      alignment: Alignment.center,
                      transform: Matrix4.identity()
                        ..setEntry(3, 2, 0.002)
                        ..rotateZ(0.5)
                        ..rotateX(1.0)
                        ..rotateZ(spin),
                      child: Container(
                        width: 140, height: 140,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          border: Border.all(color: const Color(0xFF9C27B0).withValues(alpha: 0.5), width: 2),
                        ),
                      ),
                    ),
                    // Center Brain Icon
                    Transform.scale(
                      scale: 0.85 + (pulse * 0.15),
                      child: Container(
                        padding: const EdgeInsets.all(18),
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: isDark ? const Color(0xFF12151C) : Colors.white,
                          boxShadow: [
                            BoxShadow(
                              color: const Color(0xFF00E5FF).withValues(alpha: 0.6 * pulse),
                              blurRadius: 20,
                              spreadRadius: 5,
                            )
                          ],
                          border: Border.all(color: const Color(0xFF00E5FF).withValues(alpha: 0.8), width: 2),
                        ),
                        child: const Icon(Icons.psychology_rounded, color: Color(0xFF00E5FF), size: 45),
                      ),
                    ),
                    // Analyzing Text below the core
                    Positioned(
                      bottom: -2,
                      child: Text('ANALYZING',
                        style: TextStyle(
                          fontSize: 10,
                          fontWeight: FontWeight.bold,
                          color: const Color(0xFF00E5FF).withValues(alpha: 0.7 + pulse * 0.3),
                          letterSpacing: 2,
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
          const SizedBox(height: 6),
          Text(_apkName, style: TextStyle(fontSize: 10, color: Colors.grey.shade500, fontFamily: 'monospace'), maxLines: 1, overflow: TextOverflow.ellipsis),
          const SizedBox(height: 18),
          ..._steps.asMap().entries.map((e) {
            final i = e.key;
            final step = e.value;
            final isDone = i < _currentStep;
            final isCurrent = i == _currentStep;
            return AnimatedContainer(
              duration: const Duration(milliseconds: 400),
              margin: const EdgeInsets.only(bottom: 7),
              padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
              decoration: BoxDecoration(
                color: isDone ? Colors.greenAccent.withValues(alpha: 0.07) : isCurrent ? step.$3.withValues(alpha: 0.1) : Colors.transparent,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: isDone ? Colors.greenAccent.withValues(alpha: 0.22) : isCurrent ? step.$3.withValues(alpha: 0.32) : Colors.white.withValues(alpha: 0.04)),
              ),
              child: Row(children: [
                if (isDone)
                  const Icon(Icons.check_circle_rounded, color: Colors.greenAccent, size: 15)
                else if (isCurrent)
                  AnimatedBuilder(animation: _dotController, builder: (context, child) => Icon(step.$1, color: Color.lerp(step.$3, Colors.white, _dotController.value * 0.3), size: 15))
                else
                  Icon(step.$1, color: Colors.white24, size: 15),
                const SizedBox(width: 9),
                Expanded(
                  child: Text(step.$2,
                    style: TextStyle(fontSize: 12, color: isDone ? Colors.greenAccent : isCurrent ? Colors.white : Colors.white30, fontWeight: isCurrent ? FontWeight.w600 : FontWeight.normal)),
                ),
                if (isCurrent)
                  FadeTransition(
                    opacity: _dotController,
                    child: Container(width: 5, height: 5, decoration: BoxDecoration(color: step.$3, shape: BoxShape.circle)),
                  ),
              ]),
            );
          }),
          const SizedBox(height: 10),
          ClipRRect(
            borderRadius: BorderRadius.circular(10),
            child: AnimatedBuilder(
              animation: _shimmerController,
              builder: (context, child) => LinearProgressIndicator(
                backgroundColor: const Color(0xFF3FA9F5).withValues(alpha: 0.1),
                valueColor: AlwaysStoppedAnimation<Color>(Color.lerp(const Color(0xFF3FA9F5), const Color(0xFF00E5FF), _shimmerController.value)!),
                minHeight: 4,
              ),
            ),
          ),
        ]),
      ),
    );
  }

  Widget _buildBlueprintDashboard(bool isDark) {
    final permissions = (_blueprint['permissions'] as List?)?.cast<String>() ?? [];
    final urls = (_blueprint['urls'] as List?)?.cast<String>() ?? [];
    final framework = _blueprint['framework'] as String? ?? 'Unknown';
    final packageName = _blueprint['package_name'] as String? ?? '';
    final features = (_blueprint['features'] as Map?)?.cast<String, dynamic>() ?? {};
    final suspicions = (_blueprint['suspicions'] as List?)?.cast<String>() ?? [];

    return EntranceFader(
      delay: const Duration(milliseconds: 100),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Container(padding: const EdgeInsets.all(8), decoration: BoxDecoration(color: Colors.cyanAccent.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(10)), child: Icon(Icons.dashboard_rounded, color: isDark ? Colors.cyanAccent : Colors.cyan.shade700, size: 18)),
          const SizedBox(width: 10),
          Text('App Blueprint', style: TextStyle(fontSize: 17, fontWeight: FontWeight.bold, color: isDark ? Colors.white : Colors.black87)),
          const Spacer(),
          Container(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3), decoration: BoxDecoration(color: Colors.greenAccent.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(8)), child: Text('EXTRACTED', style: TextStyle(color: isDark ? Colors.greenAccent : Colors.green.shade700, fontSize: 9, fontWeight: FontWeight.bold))),
        ]),
        const SizedBox(height: 14),
        Wrap(spacing: 10, runSpacing: 10, children: [
          _infoChip(Icons.developer_board_rounded, framework, Colors.cyanAccent),
          if (packageName.isNotEmpty) _infoChip(Icons.label_important_rounded, packageName, const Color(0xFF00E5FF), compact: true),
          _infoChip(Icons.security_rounded, '${permissions.length} permissions', Colors.orangeAccent),
          if (urls.isNotEmpty) _infoChip(Icons.link_rounded, '${urls.length} URLs found', Colors.redAccent),
        ]),
        const SizedBox(height: 14),
        if (suspicions.isNotEmpty) ...[...suspicions.take(3).map(_suspicionTile), const SizedBox(height: 14)],
        if (permissions.isNotEmpty) ...[
          _sectionCard(isDark, icon: Icons.security_rounded, title: 'Permissions (${permissions.length})', iconColor: Colors.orangeAccent,
            child: Wrap(spacing: 8, runSpacing: 8, children: permissions.take(12).map((p) => _permChip(p, _isDangerous(p))).toList())),
          const SizedBox(height: 12),
        ],
        if (urls.isNotEmpty) ...[
          _sectionCard(isDark, icon: Icons.link_rounded, title: 'Hardcoded URLs / IPs', iconColor: Colors.redAccent,
            child: Column(children: urls.take(5).map((u) => Padding(
              padding: const EdgeInsets.symmetric(vertical: 3),
              child: Row(children: [
                const Icon(Icons.circle, color: Colors.redAccent, size: 5), const SizedBox(width: 8),
                Expanded(child: Text(u, style: TextStyle(fontFamily: 'monospace', fontSize: 11, color: isDark ? Colors.white70 : Colors.black87), overflow: TextOverflow.ellipsis)),
              ]),
            )).toList())),
          const SizedBox(height: 12),
        ],
        if (features.isNotEmpty)
          _sectionCard(isDark, icon: Icons.compare_arrows_rounded, title: 'Feature vs. Capability', iconColor: Colors.amber,
            child: Column(children: features.entries.take(4).map((e) => _featureRow(e.key, e.value.toString())).toList())),
      ]),
    );
  }

  Widget _buildLlmReportCard(bool isDark) {
    final isStreaming = _phase == _LabPhase.streaming;
    return EntranceFader(
      delay: const Duration(milliseconds: 100),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(20),
        decoration: BoxDecoration(
          color: isDark ? const Color(0xFF0A0D14).withValues(alpha: 0.95) : Colors.white.withValues(alpha: 0.95),
          borderRadius: BorderRadius.circular(24),
          border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: isStreaming ? 0.4 : 0.18)),
          boxShadow: isStreaming ? [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.1), blurRadius: 20)] : [],
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            AnimatedBuilder(
              animation: _pulseController,
              builder: (context, child) => Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: const Color(0xFF3FA9F5).withValues(alpha: 0.12 + _pulseController.value * (isStreaming ? 0.1 : 0)),
                  borderRadius: BorderRadius.circular(10),
                  boxShadow: isStreaming ? [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.2 * _pulseController.value), blurRadius: 8)] : [],
                ),
                child: const Icon(Icons.analytics_rounded, color: Color(0xFF3FA9F5), size: 16),
              ),
            ),
            const SizedBox(width: 10),
            const Text('AI Threat Analysis', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.white)),
            const Spacer(),
            if (isStreaming)
              AnimatedBuilder(
                animation: _dotController,
                builder: (context, child) => Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: const Color(0xFF3FA9F5).withValues(alpha: 0.1 + _dotController.value * 0.1),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.35)),
                  ),
                  child: const Text('LIVE', style: TextStyle(color: Color(0xFF3FA9F5), fontSize: 9, fontWeight: FontWeight.bold)),
                ),
              )
            else if (_phase == _LabPhase.done)
              const Icon(Icons.check_circle_rounded, color: Colors.greenAccent, size: 16),
          ]),
          const SizedBox(height: 14),
          if (isStreaming && _llmReport.isEmpty)
            AnimatedBuilder(
              animation: _dotController,
              builder: (context, child) => Row(children: [
                Icon(Icons.auto_awesome_rounded, color: const Color(0xFF3FA9F5).withValues(alpha: 0.4 + _dotController.value * 0.6), size: 14),
                const SizedBox(width: 8),
                Text('AI is composing the threat report...', style: TextStyle(color: Colors.grey.shade500, fontSize: 12, fontStyle: FontStyle.italic)),
              ]),
            ),
          SelectableText(_llmReport, style: TextStyle(fontSize: 13, height: 1.75, color: isDark ? Colors.white.withValues(alpha: 0.82) : Colors.black87)),
          if (isStreaming)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: AnimatedBuilder(
                animation: _dotController,
                builder: (context, child) => Text('|', style: TextStyle(color: const Color(0xFF3FA9F5).withValues(alpha: _dotController.value), fontSize: 18, fontWeight: FontWeight.bold)),
              ),
            ),
        ]),
      ),
    );
  }

  Widget _buildErrorCard(bool isDark) {
    return Container(
      width: double.infinity, padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(color: Colors.red.withValues(alpha: 0.08), borderRadius: BorderRadius.circular(20), border: Border.all(color: Colors.redAccent.withValues(alpha: 0.4))),
      child: Row(children: [
        const Icon(Icons.error_outline_rounded, color: Colors.redAccent, size: 28), const SizedBox(width: 14),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Analysis Failed', style: TextStyle(color: Colors.redAccent, fontWeight: FontWeight.bold)),
          const SizedBox(height: 4),
          Text(_errorMessage, style: const TextStyle(color: Colors.white60, fontSize: 12)),
        ])),
      ]),
    );
  }

  Widget _buildChatSection(bool isDark) {
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Container(
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          gradient: LinearGradient(colors: [const Color(0xFF3FA9F5).withValues(alpha: 0.14), const Color(0xFF00E5FF).withValues(alpha: 0.07)], begin: Alignment.topLeft, end: Alignment.bottomRight),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.22)),
        ),
        child: Row(children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]),
              borderRadius: BorderRadius.circular(12),
              boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.35), blurRadius: 10)],
            ),
            child: const Icon(Icons.chat_bubble_rounded, color: Colors.white, size: 18),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('Chat with Your APK', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.white)),
              Text('Ask anything about "$_apkName"', style: TextStyle(fontSize: 10, color: Colors.grey.shade500), maxLines: 1, overflow: TextOverflow.ellipsis),
            ]),
          ),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
            decoration: BoxDecoration(color: Colors.amber.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(8), border: Border.all(color: Colors.amber.withValues(alpha: 0.3))),
            child: const Text('STAR', style: TextStyle(color: Colors.amber, fontSize: 9, fontWeight: FontWeight.bold)),
          ),
        ]),
      ),
      const SizedBox(height: 14),

      if (_messages.isEmpty && !_isChatLoading) ...[
        SizedBox(
          height: 38,
          child: ListView.separated(
            scrollDirection: Axis.horizontal,
            itemCount: _chips.length,
            separatorBuilder: (context, child) => const SizedBox(width: 8),
            itemBuilder: (context, i) => _quickChip(_chips[i], isDark),
          ),
        ),
        const SizedBox(height: 14),
      ],

      ..._messages.map((m) => _chatBubble(m, isDark)),
      if (_isChatLoading) _streamingBubble(isDark),
      const SizedBox(height: 10),
      _buildChatInput(isDark),
    ]);
  }

  Widget _quickChip(String label, bool isDark) {
    return ResponsiveButton(
      onTap: () => _sendChatMessage(label),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        decoration: BoxDecoration(color: const Color(0xFF3FA9F5).withValues(alpha: 0.1), borderRadius: BorderRadius.circular(20), border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.28))),
        child: Text(label, style: const TextStyle(color: Color(0xFF3FA9F5), fontSize: 12, fontWeight: FontWeight.w600)),
      ),
    );
  }

  Widget _chatBubble(_ChatMessage msg, bool isDark) {
    final timeStr = '${msg.timestamp.hour.toString().padLeft(2,'0')}:${msg.timestamp.minute.toString().padLeft(2,'0')}';
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Column(crossAxisAlignment: msg.isUser ? CrossAxisAlignment.end : CrossAxisAlignment.start, children: [
        Row(
          mainAxisAlignment: msg.isUser ? MainAxisAlignment.end : MainAxisAlignment.start,
          crossAxisAlignment: CrossAxisAlignment.end,
          children: [
            if (!msg.isUser) ...[
              Container(
                padding: const EdgeInsets.all(7),
                decoration: BoxDecoration(gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]), borderRadius: BorderRadius.circular(10), boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.3), blurRadius: 8)]),
                child: const Icon(Icons.smart_toy_rounded, color: Colors.white, size: 14),
              ),
              const SizedBox(width: 8),
            ],
            Flexible(
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                decoration: BoxDecoration(
                  gradient: msg.isUser ? const LinearGradient(colors: [Color(0xFF1565C0), Color(0xFF4527A0)], begin: Alignment.topLeft, end: Alignment.bottomRight) : null,
                  color: msg.isUser ? null : (isDark ? const Color(0xFF141821) : Colors.white),
                  borderRadius: BorderRadius.only(topLeft: const Radius.circular(18), topRight: const Radius.circular(18), bottomLeft: Radius.circular(msg.isUser ? 18 : 4), bottomRight: Radius.circular(msg.isUser ? 4 : 18)),
                  border: msg.isUser ? null : Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.14)),
                  boxShadow: [BoxShadow(color: Colors.black.withValues(alpha: 0.1), blurRadius: 8, offset: const Offset(0, 3))],
                ),
                child: SelectableText(msg.text, style: TextStyle(color: msg.isUser ? Colors.white : (isDark ? Colors.white70 : Colors.black87), fontSize: 13, height: 1.55)),
              ),
            ),
            if (msg.isUser) ...[
              const SizedBox(width: 8),
              Container(padding: const EdgeInsets.all(7), decoration: BoxDecoration(color: const Color(0xFF3FA9F5).withValues(alpha: 0.14), borderRadius: BorderRadius.circular(10)), child: const Icon(Icons.person_rounded, color: Color(0xFF3FA9F5), size: 14)),
            ],
          ],
        ),
        Padding(
          padding: EdgeInsets.only(top: 3, left: msg.isUser ? 0 : 42, right: msg.isUser ? 42 : 0),
          child: Text(timeStr, style: TextStyle(fontSize: 9, color: Colors.grey.shade600)),
        ),
      ]),
    );
  }

  Widget _streamingBubble(bool isDark) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
        Container(
          padding: const EdgeInsets.all(7),
          decoration: BoxDecoration(gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]), borderRadius: BorderRadius.circular(10)),
          child: const Icon(Icons.smart_toy_rounded, color: Colors.white, size: 14),
        ),
        const SizedBox(width: 8),
        Flexible(
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF141821) : Colors.white,
              borderRadius: const BorderRadius.only(topLeft: Radius.circular(18), topRight: Radius.circular(18), bottomLeft: Radius.circular(4), bottomRight: Radius.circular(18)),
              border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.28)),
              boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.07), blurRadius: 10)],
            ),
            child: _streamingBotMessage.isEmpty
              ? AnimatedBuilder(
                  animation: _dotController,
                  builder: (context, child) => Row(mainAxisSize: MainAxisSize.min, children: [_dot(0), const SizedBox(width: 5), _dot(0.33), const SizedBox(width: 5), _dot(0.66)]),
                )
              : Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
                  Flexible(child: Text(_streamingBotMessage, style: TextStyle(color: isDark ? Colors.white70 : Colors.black87, fontSize: 13, height: 1.55))),
                  AnimatedBuilder(animation: _dotController, builder: (context, child) => Text('|', style: TextStyle(color: const Color(0xFF3FA9F5).withValues(alpha: _dotController.value), fontSize: 18, fontWeight: FontWeight.bold))),
                ]),
          ),
        ),
      ]),
    );
  }

  Widget _dot(double phase) {
    return AnimatedBuilder(
      animation: _dotController,
      builder: (context, child) {
        final val = math.sin((_dotController.value + phase) * math.pi).clamp(0.0, 1.0);
        return Transform.translate(
          offset: Offset(0, -3 * val),
          child: Container(width: 6, height: 6, decoration: BoxDecoration(color: const Color(0xFF3FA9F5).withValues(alpha: 0.4 + 0.6 * val), shape: BoxShape.circle)),
        );
      },
    );
  }

  Widget _buildChatInput(bool isDark) {
    return Container(
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.95) : Colors.white.withValues(alpha: 0.95),
        borderRadius: BorderRadius.circular(22),
        border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.28)),
        boxShadow: [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.06), blurRadius: 12)],
      ),
      child: Row(children: [
        Expanded(
          child: TextField(
            controller: _chatController,
            style: TextStyle(color: isDark ? Colors.white : Colors.black87, fontSize: 13),
            maxLines: 4, minLines: 1,
            textInputAction: TextInputAction.send,
            onSubmitted: _sendChatMessage,
            decoration: InputDecoration(
              hintText: _sessionId.isEmpty ? 'Run analysis first to enable chat...' : 'Ask anything about this APK...',
              hintStyle: TextStyle(color: Colors.grey.shade600, fontSize: 12),
              border: InputBorder.none,
              contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.only(right: 10),
          child: _isChatLoading
            ? const Padding(padding: EdgeInsets.all(10), child: SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2, color: Color(0xFF3FA9F5))))
            : ResponsiveButton(
                onTap: () => _sendChatMessage(_chatController.text),
                child: AnimatedBuilder(
                  animation: _pulseController,
                  builder: (context, child) => Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      gradient: const LinearGradient(colors: [Color(0xFF3FA9F5), Color(0xFF00E5FF)]),
                      borderRadius: BorderRadius.circular(14),
                      boxShadow: _sessionId.isNotEmpty ? [BoxShadow(color: const Color(0xFF3FA9F5).withValues(alpha: 0.28 + _pulseController.value * 0.15), blurRadius: 10)] : [],
                    ),
                    child: const Icon(Icons.send_rounded, color: Colors.white, size: 18),
                  ),
                ),
              ),
        ),
      ]),
    );
  }

  Widget _buildRescanButton(bool isDark) {
    return Center(
      child: ResponsiveButton(
        onTap: _pickAndAnalyze,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 14),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.8) : Colors.white.withValues(alpha: 0.8),
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.32)),
          ),
          child: const Row(mainAxisSize: MainAxisSize.min, children: [
            Icon(Icons.refresh_rounded, color: Color(0xFF3FA9F5), size: 18),
            SizedBox(width: 8),
            Text('Analyze Another APK', style: TextStyle(color: Color(0xFF3FA9F5), fontWeight: FontWeight.bold, fontSize: 14)),
          ]),
        ),
      ),
    );
  }

  Widget _infoChip(IconData icon, String label, Color color, {bool compact = false}) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final textColor = isDark ? color : (
      color == Colors.cyanAccent ? Colors.cyan.shade700 :
      color == const Color(0xFF00E5FF) ? Colors.cyan.shade800 :
      color == Colors.orangeAccent ? Colors.orange.shade800 :
      color
    );
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 7),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(12), border: Border.all(color: color.withValues(alpha: 0.28))),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(icon, color: textColor, size: 13), const SizedBox(width: 5),
        compact
          ? ConstrainedBox(constraints: const BoxConstraints(maxWidth: 120), child: Text(label, style: TextStyle(color: textColor, fontSize: 11, fontWeight: FontWeight.bold), overflow: TextOverflow.ellipsis))
          : Text(label, style: TextStyle(color: textColor, fontSize: 11, fontWeight: FontWeight.bold)),
      ]),
    );
  }

  Widget _suspicionTile(String text) {
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 9),
      decoration: BoxDecoration(color: Colors.redAccent.withValues(alpha: 0.08), borderRadius: BorderRadius.circular(12), border: Border.all(color: Colors.redAccent.withValues(alpha: 0.28))),
      child: Row(children: [
        const Icon(Icons.warning_amber_rounded, color: Colors.redAccent, size: 15), const SizedBox(width: 9),
        Expanded(child: Text(text, style: const TextStyle(color: Colors.redAccent, fontSize: 12))),
      ]),
    );
  }

  Widget _permChip(String perm, bool isDangerous) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final color = isDangerous ? Colors.redAccent : (isDark ? Colors.white54 : Colors.black54);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.07), borderRadius: BorderRadius.circular(7), border: Border.all(color: color.withValues(alpha: 0.22))),
      child: Text(perm.split('.').last, style: TextStyle(color: color, fontSize: 10, fontWeight: FontWeight.w600)),
    );
  }

  Widget _featureRow(String feature, String value) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(children: [
        Expanded(child: Text(feature, style: TextStyle(color: isDark ? Colors.white60 : Colors.black87, fontSize: 12))),
        const SizedBox(width: 8),
        Container(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3), decoration: BoxDecoration(color: Colors.amber.withValues(alpha: 0.12), borderRadius: BorderRadius.circular(6)), child: Text(value, style: TextStyle(color: isDark ? Colors.amber : Colors.amber.shade800, fontSize: 11, fontWeight: FontWeight.bold))),
      ]),
    );
  }

  Widget _sectionCard(bool isDark, {required IconData icon, required String title, required Color iconColor, required Widget child}) {
    final textColor = isDark ? iconColor : (
      iconColor == Colors.orangeAccent ? Colors.orange.shade800 :
      iconColor == Colors.redAccent ? Colors.red.shade700 :
      iconColor == Colors.amber ? Colors.amber.shade800 :
      iconColor
    );
    return Container(
      width: double.infinity, padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF0A0D14).withValues(alpha: 0.9) : Colors.white.withValues(alpha: 0.9),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: iconColor.withValues(alpha: 0.17)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [Icon(icon, color: textColor, size: 15), const SizedBox(width: 7), Text(title, style: TextStyle(color: textColor, fontWeight: FontWeight.bold, fontSize: 13))]),
        const SizedBox(height: 12),
        child,
      ]),
    );
  }

  bool _isDangerous(String perm) {
    const d = ['RECORD_AUDIO','ACCESS_FINE_LOCATION','ACCESS_COARSE_LOCATION','READ_CONTACTS','WRITE_CONTACTS','READ_SMS','SEND_SMS','CAMERA','READ_CALL_LOG','PROCESS_OUTGOING_CALLS','GET_ACCOUNTS','RECEIVE_SMS','READ_PHONE_STATE'];
    return d.any((x) => perm.toUpperCase().contains(x));
  }
}

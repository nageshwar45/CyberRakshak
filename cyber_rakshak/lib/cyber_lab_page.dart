import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';
import 'utils.dart';

class CyberLabPage extends StatefulWidget {
  final bool showBackButton;
  final VoidCallback? onBack;
  const CyberLabPage({super.key, this.showBackButton = true, this.onBack});

  @override
  State<CyberLabPage> createState() => _CyberLabPageState();
}

class _CyberLabPageState extends State<CyberLabPage> with SingleTickerProviderStateMixin {
  late AnimationController _pulseController;
  int? _selectedThreatIndex;
  bool _isAnalyzing = false;

  final List<Map<String, dynamic>> _threats = [
    {
      'name': 'WhatsApp_Mod_Gold.apk',
      'source': 'External Download',
      'risk': 'CRITICAL',
      'color': Colors.redAccent,
      'details': 'Hidden spyware detected in manifest. Attempting to record audio in background.',
    },
    {
      'name': 'Free_Tokens_Generator.exe',
      'source': 'Link Analysis',
      'risk': 'HIGH',
      'color': Colors.orangeAccent,
      'details': 'Ransomware signatures found. May encrypt local documents if executed.',
    },
    {
      'name': 'System_Optimizer_Pro.apk',
      'source': 'Internal Storage',
      'risk': 'MEDIUM',
      'color': Colors.yellow.shade700,
      'details': 'Aggressive Adware. Overlays invisible windows to hijack user clicks.',
    },
  ];

  @override
  void initState() {
    super.initState();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 1),
    )..repeat(reverse: true);
  }

  @override
  void dispose() {
    _pulseController.dispose();
    super.dispose();
  }

  void _startAnalysis(int index) {
    setState(() {
      _selectedThreatIndex = index;
      _isAnalyzing = true;
    });

    // Simulate AI analysis delay
    Future.delayed(const Duration(seconds: 2), () {
      if (mounted) {
        setState(() {
          _isAnalyzing = false;
        });
      }
    });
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
        leading: widget.showBackButton ? Padding(
          padding: const EdgeInsets.all(8.0),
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
        ) : null,
        title: Text(
          s.cyberLab,
          style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold),
        ),
        centerTitle: true,
        automaticallyImplyLeading: false,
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
                  const SizedBox(height: 10),
                  _buildLabHeader(isDark, s),
                  const SizedBox(height: 30),
                  Text(
                    "Select a file to inspect:",
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600, color: isDark ? Colors.white70 : Colors.black54),
                  ),
                  const SizedBox(height: 15),
                  ...List.generate(_threats.length, (index) => _buildThreatCard(index, isDark)),
                  
                  if (_selectedThreatIndex != null) ...[
                    const SizedBox(height: 40),
                    _buildAnalysisSection(isDark, s),
                  ],
                  const SizedBox(height: 100),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLabHeader(bool isDark, S s) {
    return EntranceFader(
      delay: const Duration(milliseconds: 200),
      child: Container(
        padding: const EdgeInsets.all(20),
        decoration: BoxDecoration(
          color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.5) : Colors.white.withValues(alpha: 0.5),
          borderRadius: BorderRadius.circular(24),
          border: Border.all(color: Colors.white.withValues(alpha: 0.1)),
        ),
        child: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.blueAccent.withValues(alpha: 0.1),
                shape: BoxShape.circle,
              ),
              child: const Icon(Icons.psychology_rounded, color: Colors.blueAccent, size: 32),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text("AI-Deep Insights", style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
                  const SizedBox(height: 4),
                  Text("See what's inside the malicious apps.", style: TextStyle(fontSize: 12, color: Colors.grey.shade600)),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildThreatCard(int index, bool isDark) {
    final threat = _threats[index];
    final isSelected = _selectedThreatIndex == index;

    return EntranceFader(
      delay: Duration(milliseconds: 300 + (index * 100)),
      offset: const Offset(0, 20),
      child: Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: ResponsiveButton(
          onTap: () => _startAnalysis(index),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 300),
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: isDark ? const Color(0xFF12151C) : Colors.white,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: isSelected ? threat['color'] : Colors.transparent,
                width: 2,
              ),
              boxShadow: [
                BoxShadow(color: Colors.black.withValues(alpha: 0.05), blurRadius: 10, offset: const Offset(0, 4)),
              ],
            ),
            child: Row(
              children: [
                Icon(Icons.bug_report_rounded, color: threat['color'], size: 28),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(threat['name'], style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
                      Text(threat['source'], style: const TextStyle(fontSize: 11, color: Colors.grey)),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  decoration: BoxDecoration(
                    color: threat['color'].withOpacity(0.1),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    threat['risk'],
                    style: TextStyle(color: threat['color'], fontSize: 10, fontWeight: FontWeight.bold),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildAnalysisSection(bool isDark, S s) {
    final threat = _threats[_selectedThreatIndex!];

    return EntranceFader(
      delay: const Duration(milliseconds: 100),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.analytics_outlined, size: 20, color: Colors.blueAccent),
              const SizedBox(width: 8),
              Text(
                "Ollama AI Analysis Report",
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
              ),
            ],
          ),
          const SizedBox(height: 15),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: isDark ? Colors.black.withValues(alpha: 0.3) : Colors.white,
              borderRadius: BorderRadius.circular(24),
              border: Border.all(color: Colors.blueAccent.withValues(alpha: 0.2)),
            ),
            child: _isAnalyzing
              ? Column(
                  children: [
                    const SizedBox(height: 20),
                    ScaleTransition(
                      scale: Tween(begin: 1.0, end: 1.2).animate(_pulseController),
                      child: const Icon(Icons.auto_awesome_rounded, color: Colors.blueAccent, size: 40),
                    ),
                    const SizedBox(height: 20),
                    const Text("AI is decyphering code structure...", style: TextStyle(color: Colors.grey, fontSize: 13)),
                    const SizedBox(height: 10),
                    LinearProgressIndicator(
                      backgroundColor: Colors.blueAccent.withValues(alpha: 0.1),
                      color: Colors.blueAccent,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    const SizedBox(height: 20),
                  ],
                )
              : Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const Icon(Icons.verified_rounded, color: Colors.green, size: 16),
                        const SizedBox(width: 5),
                        Text("Analysis Complete", style: TextStyle(color: Colors.green.shade400, fontWeight: FontWeight.bold, fontSize: 12)),
                      ],
                    ),
                    const SizedBox(height: 15),
                    Text(
                      threat['details'],
                      style: TextStyle(
                        fontSize: 14, 
                        height: 1.5, 
                        color: isDark ? Colors.white70 : Colors.black87,
                        fontFamily: 'monospace',
                      ),
                    ),
                    const SizedBox(height: 20),
                    Text(
                      "Recommendation:",
                      style: TextStyle(fontWeight: FontWeight.bold, color: threat['color'], fontSize: 13),
                    ),
                    const SizedBox(height: 5),
                    const Text(
                      "Do not grant storage or microphone permissions. Immediate uninstallation recommended.",
                      style: TextStyle(fontSize: 12, color: Colors.grey),
                    ),
                  ],
                ),
          ),
        ],
      ),
    );
  }
}

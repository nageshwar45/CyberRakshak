import 'package:flutter/material.dart';
import 'dart:ui';

class PremiumLoadingOverlay extends StatefulWidget {
  const PremiumLoadingOverlay({super.key});

  static void show(BuildContext context) {
    showDialog(
      context: context,
      barrierDismissible: false,
      barrierColor: Colors.black.withValues(alpha: 0.6),
      builder: (_) => const PremiumLoadingOverlay(),
    );
  }

  @override
  State<PremiumLoadingOverlay> createState() => _PremiumLoadingOverlayState();
}

class _PremiumLoadingOverlayState extends State<PremiumLoadingOverlay> with TickerProviderStateMixin {
  late AnimationController _rotateController;
  late AnimationController _pulseController;
  late AnimationController _textController;
  
  int _statusIndex = 0;
  final List<String> _statuses = [
    "Initializing Secure Channel...",
    "Scanning Identity Matrix...",
    "Verifying Credentials...",
    "Encrypting Local Vault...",
    "Establishing Neural Link...",
    "Bypassing Zero-Day Risks...",
    "Finalizing Secure Session...",
  ];

  @override
  void initState() {
    super.initState();
    _rotateController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 4),
    )..repeat();

    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1200),
    )..repeat(reverse: true);

    _textController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1000),
    )..addStatusListener((status) {
        if (status == AnimationStatus.completed) {
          setState(() {
            _statusIndex = (_statusIndex + 1) % _statuses.length;
          });
          _textController.reverse();
        } else if (status == AnimationStatus.dismissed) {
          _textController.forward();
        }
      });
    _textController.forward();
  }

  @override
  void dispose() {
    _rotateController.dispose();
    _pulseController.dispose();
    _textController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final primaryColor = Theme.of(context).primaryColor;

    return BackdropFilter(
      filter: ImageFilter.blur(sigmaX: 8, sigmaY: 8),
      child: Dialog(
        backgroundColor: Colors.transparent,
        elevation: 0,
        insetPadding: EdgeInsets.zero,
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Stack(
              alignment: Alignment.center,
              children: [
                // Outer Ring - Slow & Large
                RotationTransition(
                  turns: _rotateController,
                  child: Container(
                    width: 180,
                    height: 180,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      border: Border.all(color: primaryColor.withValues(alpha: 0.1), width: 1),
                    ),
                    child: CircularProgressIndicator(
                      value: 0.15,
                      strokeWidth: 2,
                      color: primaryColor.withValues(alpha: 0.4),
                      strokeCap: StrokeCap.round,
                    ),
                  ),
                ),
                
                // Middle Ring - Reverse & Fast
                RotationTransition(
                  turns: Tween(begin: 1.0, end: 0.0).animate(
                    CurvedAnimation(parent: _rotateController, curve: Curves.easeInOut)
                  ),
                  child: SizedBox(
                    width: 130,
                    height: 130,
                    child: CircularProgressIndicator(
                      value: 0.25,
                      strokeWidth: 8,
                      color: primaryColor.withValues(alpha: 0.6),
                      strokeCap: StrokeCap.round,
                    ),
                  ),
                ),

                // Inner Ring - Pulse & Dash
                ScaleTransition(
                  scale: Tween(begin: 0.9, end: 1.1).animate(
                    CurvedAnimation(parent: _pulseController, curve: Curves.easeInOut),
                  ),
                  child: RotationTransition(
                    turns: _rotateController,
                    child: Container(
                      width: 80,
                      height: 80,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: primaryColor.withValues(alpha: 0.2),
                          width: 1,
                        ),
                      ),
                      child: CircularProgressIndicator(
                        value: 0.4,
                        strokeWidth: 4,
                        color: primaryColor,
                        strokeCap: StrokeCap.round,
                      ),
                    ),
                  ),
                ),

                // Center Glowing Core
                Container(
                  width: 20,
                  height: 20,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: primaryColor,
                    boxShadow: [
                      BoxShadow(
                        color: primaryColor.withValues(alpha: 0.8),
                        blurRadius: 20,
                        spreadRadius: 5,
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 60),
            
            // Status Text
            FadeTransition(
              opacity: _textController,
              child: Column(
                children: [
                  Text(
                    "CYBER PROTECTION SHIELD",
                    style: TextStyle(
                      color: primaryColor,
                      fontSize: 11,
                      fontWeight: FontWeight.w900,
                      letterSpacing: 5,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Text(
                    _statuses[_statusIndex],
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 16,
                      fontWeight: FontWeight.w400,
                      fontFamily: 'monospace',
                    ),
                  ),
                ],
              ),
            ),
            
            const SizedBox(height: 50),
            
            // Modern Scanning Line
            SizedBox(
              width: 240,
              height: 2,
              child: Stack(
                children: [
                  Container(
                    width: double.infinity,
                    height: 1,
                    color: Colors.white.withValues(alpha: 0.1),
                  ),
                  AnimatedBuilder(
                    animation: _rotateController,
                    builder: (context, child) {
                      return Positioned(
                        left: 240 * _rotateController.value - 40,
                        child: Container(
                          width: 80,
                          height: 2,
                          decoration: BoxDecoration(
                            gradient: LinearGradient(
                              colors: [
                                Colors.transparent,
                                primaryColor,
                                Colors.transparent,
                              ],
                            ),
                          ),
                        ),
                      );
                    },
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

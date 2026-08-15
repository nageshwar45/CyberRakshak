import 'package:flutter/material.dart';
import 'dart:async';
import 'dart:math' as math;
import '../utils.dart'; // For cyber styles and colors

class QueueWaitWidget extends StatefulWidget {
  final int position;
  final VoidCallback onCancel;

  const QueueWaitWidget({
    Key? key,
    required this.position,
    required this.onCancel,
  }) : super(key: key);

  @override
  State<QueueWaitWidget> createState() => _QueueWaitWidgetState();
}

class _QueueWaitWidgetState extends State<QueueWaitWidget> with TickerProviderStateMixin {
  late AnimationController _pulseController;
  late AnimationController _spinController;
  
  int _factIndex = 0;
  Timer? _factTimer;

  final List<String> _cyberFacts = [
    "Did you know? The first mobile virus, 'Cabir', was discovered in 2004 and spread via Bluetooth.",
    "Over 24,000 malicious mobile apps are blocked every single day.",
    "Ransomware attacks happen every 14 seconds globally.",
    "CyberRakshak's dynamic engine detonates malware in a safe, isolated sandbox.",
    "Static Analysis inspects code without running it, catching 70% of known threats instantly.",
    "The LLM (Brain 3) analyzes behavior chains to detect zero-day phishing patterns.",
    "A single Android malware app can silently subscribe you to premium SMS services.",
    "Keep your app permissions strict! 90% of spyware relies on excessive permissions.",
  ];

  @override
  void initState() {
    super.initState();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1500),
    )..repeat(reverse: true);

    _spinController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 4),
    )..repeat();

    _factTimer = Timer.periodic(const Duration(seconds: 5), (timer) {
      if (mounted) {
        setState(() {
          _factIndex = (_factIndex + 1) % _cyberFacts.length;
        });
      }
    });
  }

  @override
  void dispose() {
    _pulseController.dispose();
    _spinController.dispose();
    _factTimer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: const Color(0xFF0A0E17),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: Colors.blueAccent.withOpacity(0.3), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: Colors.blueAccent.withOpacity(0.1),
            blurRadius: 20,
            spreadRadius: 2,
          )
        ],
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          // Glowing Pulse and Position
          Stack(
            alignment: Alignment.center,
            children: [
              AnimatedBuilder(
                animation: _pulseController,
                builder: (context, child) {
                  return Container(
                    width: 120 + (_pulseController.value * 20),
                    height: 120 + (_pulseController.value * 20),
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: Colors.blueAccent.withOpacity(0.1 + (_pulseController.value * 0.1)),
                    ),
                  );
                },
              ),
              AnimatedBuilder(
                animation: _spinController,
                builder: (context, child) {
                  return Transform.rotate(
                    angle: _spinController.value * 2 * math.pi,
                    child: Container(
                      width: 100,
                      height: 100,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: Colors.cyanAccent.withOpacity(0.5),
                          width: 2,
                          style: BorderStyle.solid,
                        ),
                      ),
                    ),
                  );
                },
              ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    "QUEUE",
                    style: TextStyle(
                      color: Colors.white54,
                      fontSize: 10,
                      fontWeight: FontWeight.bold,
                      letterSpacing: 2,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    "#${widget.position}",
                    style: const TextStyle(
                      color: Colors.cyanAccent,
                      fontSize: 36,
                      fontWeight: FontWeight.w900,
                      shadows: [
                        Shadow(color: Colors.cyanAccent, blurRadius: 10),
                      ],
                    ),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 24),
          
          // Waiting Text
          const Text(
            "Waiting for a secure sandbox...",
            style: TextStyle(
              color: Colors.white,
              fontSize: 16,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            "Estimated wait: ~${widget.position * 30} seconds",
            style: TextStyle(
              color: Colors.white.withOpacity(0.6),
              fontSize: 13,
            ),
          ),
          
          const SizedBox(height: 24),
          const Divider(color: Colors.white12),
          const SizedBox(height: 16),
          
          // Cyber Facts Carousel
          SizedBox(
            height: 80,
            child: AnimatedSwitcher(
              duration: const Duration(milliseconds: 500),
              transitionBuilder: (Widget child, Animation<double> animation) {
                return FadeTransition(
                  opacity: animation,
                  child: SlideTransition(
                    position: Tween<Offset>(
                      begin: const Offset(0.0, 0.2),
                      end: Offset.zero,
                    ).animate(animation),
                    child: child,
                  ),
                );
              },
              child: Container(
                key: ValueKey<int>(_factIndex),
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                decoration: BoxDecoration(
                  color: Colors.white.withOpacity(0.05),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.lightbulb_outline, color: Colors.amber, size: 24),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        _cyberFacts[_factIndex],
                        style: const TextStyle(
                          color: Colors.white70,
                          fontSize: 13,
                          height: 1.4,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          
          const SizedBox(height: 24),
          
          // Cancel Button
          TextButton.icon(
            onPressed: widget.onCancel,
            icon: const Icon(Icons.close, color: Colors.redAccent, size: 20),
            label: const Text(
              "CANCEL SCAN",
              style: TextStyle(
                color: Colors.redAccent,
                fontWeight: FontWeight.bold,
                letterSpacing: 1,
              ),
            ),
            style: TextButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
              backgroundColor: Colors.redAccent.withOpacity(0.1),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: Colors.redAccent.withOpacity(0.3)),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

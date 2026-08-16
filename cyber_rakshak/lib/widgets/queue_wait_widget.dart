import 'package:flutter/material.dart';
import 'dart:async';
import 'dart:math' as math;

class QueueWaitWidget extends StatefulWidget {
  final int position;
  final int estimatedWaitSeconds;
  final VoidCallback onCancel;

  const QueueWaitWidget({
    super.key,
    required this.position,
    this.estimatedWaitSeconds = 0,
    required this.onCancel,
  });

  @override
  State<QueueWaitWidget> createState() => _QueueWaitWidgetState();
}

class _QueueWaitWidgetState extends State<QueueWaitWidget>
    with TickerProviderStateMixin {
  late AnimationController _pulseController;
  late AnimationController _spinController;
  late AnimationController _glowController;
  late AnimationController _waveController;

  int _factIndex = 0;
  Timer? _factTimer;

  // Live countdown
  late int _countdownSeconds;
  Timer? _countdownTimer;

  final List<(IconData, String)> _cyberFacts = [
    (Icons.bug_report_rounded, "The first mobile virus, 'Cabir', was discovered in 2004 and spread via Bluetooth."),
    (Icons.shield_rounded, "Over 24,000 malicious mobile apps are blocked every single day."),
    (Icons.lock_clock_rounded, "Ransomware attacks happen every 14 seconds globally."),
    (Icons.science_rounded, "CyberRakshak's dynamic engine detonates malware in a safe, isolated sandbox."),
    (Icons.psychology_rounded, "Static Analysis inspects code without running it, catching 70% of known threats."),
    (Icons.smart_toy_rounded, "Brain 3 LLM analyzes behavior chains to detect zero-day phishing patterns."),
    (Icons.sms_failed_rounded, "A single malware app can silently subscribe you to premium SMS services."),
    (Icons.security_rounded, "Keep your permissions strict! 90% of spyware relies on excessive permissions."),
    (Icons.memory_rounded, "Dynamic analysis runs APKs in an emulator to observe actual runtime behavior."),
    (Icons.fingerprint_rounded, "CyberRakshak computes SHA-256 hashes to identify APKs across all users."),
  ];

  @override
  void initState() {
    super.initState();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2000),
    )..repeat(reverse: true);

    _spinController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 6),
    )..repeat();

    _glowController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1200),
    )..repeat(reverse: true);

    _waveController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 3),
    )..repeat();

    // Rotating facts
    _factTimer = Timer.periodic(const Duration(seconds: 6), (timer) {
      if (mounted) {
        setState(() => _factIndex = (_factIndex + 1) % _cyberFacts.length);
      }
    });

    // Live countdown
    _countdownSeconds = widget.estimatedWaitSeconds > 0
        ? widget.estimatedWaitSeconds
        : widget.position * 30;
    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (mounted && _countdownSeconds > 0) {
        setState(() => _countdownSeconds--);
      }
    });
  }

  @override
  void didUpdateWidget(covariant QueueWaitWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    // When backend sends updated position/estimate, reset countdown
    if (widget.estimatedWaitSeconds != oldWidget.estimatedWaitSeconds ||
        widget.position != oldWidget.position) {
      _countdownSeconds = widget.estimatedWaitSeconds > 0
          ? widget.estimatedWaitSeconds
          : widget.position * 30;
    }
  }

  @override
  void dispose() {
    _pulseController.dispose();
    _spinController.dispose();
    _glowController.dispose();
    _waveController.dispose();
    _factTimer?.cancel();
    _countdownTimer?.cancel();
    super.dispose();
  }

  String _formatCountdown(int seconds) {
    if (seconds <= 0) return 'Any moment now...';
    final m = seconds ~/ 60;
    final s = seconds % 60;
    if (m > 0) return '~${m}m ${s.toString().padLeft(2, '0')}s';
    return '~${s}s';
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;

    return AnimatedBuilder(
      animation: _glowController,
      builder: (context, child) => Container(
        padding: const EdgeInsets.all(24),
        decoration: BoxDecoration(
          color: isDark ? const Color(0xFF0A0E17) : const Color(0xFFF0F4FF),
          borderRadius: BorderRadius.circular(28),
          border: Border.all(
            color: Color.lerp(
              const Color(0xFF3FA9F5),
              const Color(0xFF00E5FF),
              _glowController.value,
            )!.withValues(alpha: 0.4),
            width: 1.5,
          ),
          boxShadow: [
            BoxShadow(
              color: Color.lerp(
                const Color(0xFF3FA9F5),
                const Color(0xFF00E5FF),
                _glowController.value,
              )!.withValues(alpha: isDark ? 0.15 : 0.08),
              blurRadius: 30,
              spreadRadius: 2,
            ),
          ],
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            // ── Animated Queue Position Orb ──
            _buildPositionOrb(isDark),
            const SizedBox(height: 20),

            // ── "Waiting for secure sandbox" ──
            Text(
              'Waiting for a secure sandbox...',
              style: TextStyle(
                color: isDark ? Colors.white : const Color(0xFF081B3A),
                fontSize: 17,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              'Another analysis is in progress',
              style: TextStyle(
                color: isDark ? Colors.white54 : Colors.grey[600],
                fontSize: 13,
              ),
            ),
            const SizedBox(height: 20),

            // ── Countdown Timer Card ──
            _buildCountdownCard(isDark),
            const SizedBox(height: 20),

            // ── Progress Steps ──
            _buildQueueSteps(isDark),
            const SizedBox(height: 20),

            // ── Divider ──
            Container(
              height: 1,
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: [
                    Colors.transparent,
                    (isDark ? Colors.white12 : Colors.grey.shade300),
                    Colors.transparent,
                  ],
                ),
              ),
            ),
            const SizedBox(height: 16),

            // ── Cyber Facts Carousel ──
            _buildFactCarousel(isDark),
            const SizedBox(height: 20),

            // ── Cancel Button ──
            _buildCancelButton(),
          ],
        ),
      ),
    );
  }

  Widget _buildPositionOrb(bool isDark) {
    return SizedBox(
      width: 140,
      height: 140,
      child: Stack(
        alignment: Alignment.center,
        children: [
          // Outer pulsing ring
          AnimatedBuilder(
            animation: _pulseController,
            builder: (context, child) => Container(
              width: 140,
              height: 140,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(
                  color: const Color(0xFF3FA9F5)
                      .withValues(alpha: 0.1 + _pulseController.value * 0.15),
                  width: 2,
                ),
              ),
            ),
          ),
          // Spinning arc
          AnimatedBuilder(
            animation: _spinController,
            builder: (context, child) => Transform.rotate(
              angle: _spinController.value * 2 * math.pi,
              child: CustomPaint(
                size: const Size(120, 120),
                painter: _ArcPainter(
                  color: const Color(0xFF00E5FF),
                  strokeWidth: 3,
                ),
              ),
            ),
          ),
          // Counter-spinning arc
          AnimatedBuilder(
            animation: _spinController,
            builder: (context, child) => Transform.rotate(
              angle: -_spinController.value * 1.5 * math.pi,
              child: CustomPaint(
                size: const Size(105, 105),
                painter: _ArcPainter(
                  color: const Color(0xFF3FA9F5).withValues(alpha: 0.5),
                  strokeWidth: 2,
                  startAngle: math.pi,
                ),
              ),
            ),
          ),
          // Inner glowing core
          AnimatedBuilder(
            animation: _glowController,
            builder: (context, child) => Container(
              width: 85,
              height: 85,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: isDark ? const Color(0xFF0D1220) : Colors.white,
                boxShadow: [
                  BoxShadow(
                    color: const Color(0xFF00E5FF)
                        .withValues(alpha: 0.2 + _glowController.value * 0.15),
                    blurRadius: 20,
                    spreadRadius: 2,
                  ),
                ],
              ),
            ),
          ),
          // Position text
          Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                'QUEUE',
                style: TextStyle(
                  color: isDark ? Colors.white38 : Colors.grey[500],
                  fontSize: 9,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 3,
                ),
              ),
              const SizedBox(height: 2),
              ShaderMask(
                shaderCallback: (bounds) => const LinearGradient(
                  colors: [Color(0xFF00E5FF), Color(0xFF3FA9F5)],
                ).createShader(bounds),
                child: Text(
                  '#${widget.position}',
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 32,
                    fontWeight: FontWeight.w900,
                    height: 1.1,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildCountdownCard(bool isDark) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          colors: isDark
              ? [const Color(0xFF0D1A2D), const Color(0xFF0A1525)]
              : [const Color(0xFFE8F4FD), const Color(0xFFE0F0FF)],
        ),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(
          color: const Color(0xFF3FA9F5).withValues(alpha: 0.2),
        ),
      ),
      child: Row(
        children: [
          // Countdown icon with pulse
          AnimatedBuilder(
            animation: _pulseController,
            builder: (context, child) => Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF3FA9F5)
                    .withValues(alpha: 0.1 + _pulseController.value * 0.08),
                borderRadius: BorderRadius.circular(12),
              ),
              child: const Icon(
                Icons.timer_rounded,
                color: Color(0xFF3FA9F5),
                size: 24,
              ),
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Your APK starts processing in',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w500,
                    color: isDark ? Colors.white54 : Colors.grey[600],
                  ),
                ),
                const SizedBox(height: 4),
                Row(
                  children: [
                    ShaderMask(
                      shaderCallback: (bounds) => const LinearGradient(
                        colors: [Color(0xFF00E5FF), Color(0xFF3FA9F5)],
                      ).createShader(bounds),
                      child: Text(
                        _formatCountdown(_countdownSeconds),
                        style: const TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.w900,
                          color: Colors.white,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    // Live pulse dot
                    AnimatedBuilder(
                      animation: _pulseController,
                      builder: (context, child) => Container(
                        width: 8,
                        height: 8,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: const Color(0xFF4CAF50)
                              .withValues(alpha: 0.5 + _pulseController.value * 0.5),
                          boxShadow: [
                            BoxShadow(
                              color: const Color(0xFF4CAF50)
                                  .withValues(alpha: _pulseController.value * 0.6),
                              blurRadius: 6,
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(width: 4),
                    Text(
                      'LIVE',
                      style: TextStyle(
                        fontSize: 9,
                        fontWeight: FontWeight.bold,
                        color: const Color(0xFF4CAF50).withValues(alpha: 0.8),
                        letterSpacing: 1,
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildQueueSteps(bool isDark) {
    final steps = [
      (Icons.hourglass_top_rounded, 'Waiting in queue', true),
      (Icons.science_rounded, 'Sandbox detonation', false),
      (Icons.check_circle_rounded, 'Results ready', false),
    ];

    return Row(
      children: List.generate(steps.length * 2 - 1, (index) {
        if (index.isOdd) {
          // Connector line
          return Expanded(
            child: Container(
              height: 2,
              margin: const EdgeInsets.symmetric(horizontal: 4),
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: [
                    const Color(0xFF3FA9F5).withValues(alpha: 0.4),
                    const Color(0xFF3FA9F5).withValues(alpha: 0.1),
                  ],
                ),
                borderRadius: BorderRadius.circular(1),
              ),
            ),
          );
        }

        final stepIndex = index ~/ 2;
        final step = steps[stepIndex];
        final isActive = step.$3;

        return Column(
          children: [
            AnimatedBuilder(
              animation: _pulseController,
              builder: (context, child) => Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: isActive
                      ? const Color(0xFF3FA9F5).withValues(
                          alpha: 0.15 + _pulseController.value * 0.1)
                      : (isDark ? Colors.white.withValues(alpha: 0.05) : Colors.grey.withValues(alpha: 0.1)),
                  borderRadius: BorderRadius.circular(10),
                  border: isActive
                      ? Border.all(
                          color: const Color(0xFF3FA9F5).withValues(alpha: 0.3),
                        )
                      : null,
                ),
                child: Icon(
                  step.$1,
                  size: 18,
                  color: isActive
                      ? const Color(0xFF3FA9F5)
                      : (isDark ? Colors.white30 : Colors.grey[400]),
                ),
              ),
            ),
            const SizedBox(height: 6),
            Text(
              step.$2,
              style: TextStyle(
                fontSize: 9,
                fontWeight: isActive ? FontWeight.bold : FontWeight.w500,
                color: isActive
                    ? (isDark ? Colors.white70 : const Color(0xFF081B3A))
                    : (isDark ? Colors.white30 : Colors.grey[400]),
              ),
            ),
          ],
        );
      }),
    );
  }

  Widget _buildFactCarousel(bool isDark) {
    final fact = _cyberFacts[_factIndex];
    return SizedBox(
      height: 80,
      child: AnimatedSwitcher(
        duration: const Duration(milliseconds: 600),
        transitionBuilder: (child, animation) {
          return FadeTransition(
            opacity: animation,
            child: SlideTransition(
              position: Tween<Offset>(
                begin: const Offset(0.15, 0),
                end: Offset.zero,
              ).animate(CurvedAnimation(
                parent: animation,
                curve: Curves.easeOutCubic,
              )),
              child: child,
            ),
          );
        },
        child: Container(
          key: ValueKey<int>(_factIndex),
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            color: isDark
                ? Colors.white.withValues(alpha: 0.04)
                : Colors.grey.shade100,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(
              color: isDark
                  ? Colors.white.withValues(alpha: 0.06)
                  : Colors.grey.shade200,
            ),
          ),
          child: Row(
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: Colors.amber.withValues(alpha: 0.1),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(fact.$1, color: Colors.amber, size: 20),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Text(
                      'DID YOU KNOW?',
                      style: TextStyle(
                        color: Colors.amber.withValues(alpha: 0.7),
                        fontSize: 8,
                        fontWeight: FontWeight.bold,
                        letterSpacing: 1.5,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      fact.$2,
                      style: TextStyle(
                        color: isDark ? Colors.white60 : Colors.grey[700],
                        fontSize: 12,
                        height: 1.3,
                      ),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildCancelButton() {
    return TextButton.icon(
      onPressed: widget.onCancel,
      icon: const Icon(Icons.close_rounded, color: Colors.redAccent, size: 18),
      label: const Text(
        'CANCEL SCAN',
        style: TextStyle(
          color: Colors.redAccent,
          fontWeight: FontWeight.bold,
          fontSize: 13,
          letterSpacing: 0.5,
        ),
      ),
      style: TextButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 14),
        backgroundColor: Colors.redAccent.withValues(alpha: 0.08),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: Colors.redAccent.withValues(alpha: 0.2)),
        ),
      ),
    );
  }
}

/// Custom painter for spinning arc segments
class _ArcPainter extends CustomPainter {
  final Color color;
  final double strokeWidth;
  final double startAngle;

  _ArcPainter({
    required this.color,
    required this.strokeWidth,
    this.startAngle = 0,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = color
      ..strokeWidth = strokeWidth
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;

    final rect = Rect.fromCenter(
      center: Offset(size.width / 2, size.height / 2),
      width: size.width,
      height: size.height,
    );

    // Draw a 120-degree arc
    canvas.drawArc(rect, startAngle, math.pi * 0.67, false, paint);
    // Draw a smaller opposite arc
    canvas.drawArc(
      rect,
      startAngle + math.pi,
      math.pi * 0.4,
      false,
      paint..color = color.withValues(alpha: 0.3),
    );
  }

  @override
  bool shouldRepaint(covariant _ArcPainter oldDelegate) =>
      color != oldDelegate.color || strokeWidth != oldDelegate.strokeWidth;
}

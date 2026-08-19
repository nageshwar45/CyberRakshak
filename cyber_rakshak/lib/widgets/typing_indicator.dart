import 'package:flutter/material.dart';

class TypingIndicator extends StatefulWidget {
  final Color dotColor;

  const TypingIndicator({super.key, this.dotColor = Colors.white});

  @override
  State<TypingIndicator> createState() => _TypingIndicatorState();
}

class _TypingIndicatorState extends State<TypingIndicator>
    with TickerProviderStateMixin {
  late AnimationController _controller1;
  late AnimationController _controller2;
  late AnimationController _controller3;

  @override
  void initState() {
    super.initState();

    _controller1 = AnimationController(
        vsync: this, duration: const Duration(milliseconds: 600));
    _controller2 = AnimationController(
        vsync: this, duration: const Duration(milliseconds: 600));
    _controller3 = AnimationController(
        vsync: this, duration: const Duration(milliseconds: 600));

    _controller1.addStatusListener((status) {
      if (status == AnimationStatus.completed) {
        _controller1.reverse();
      } else if (status == AnimationStatus.dismissed) {
        _controller1.forward();
      }
    });

    _controller2.addStatusListener((status) {
      if (status == AnimationStatus.completed) {
        _controller2.reverse();
      } else if (status == AnimationStatus.dismissed) {
        _controller2.forward();
      }
    });

    _controller3.addStatusListener((status) {
      if (status == AnimationStatus.completed) {
        _controller3.reverse();
      } else if (status == AnimationStatus.dismissed) {
        _controller3.forward();
      }
    });

    _controller1.forward();
    Future.delayed(const Duration(milliseconds: 200), () {
      if (mounted) _controller2.forward();
    });
    Future.delayed(const Duration(milliseconds: 400), () {
      if (mounted) _controller3.forward();
    });
  }

  @override
  void dispose() {
    _controller1.dispose();
    _controller2.dispose();
    _controller3.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        _buildDot(_controller1),
        const SizedBox(width: 4),
        _buildDot(_controller2),
        const SizedBox(width: 4),
        _buildDot(_controller3),
      ],
    );
  }

  Widget _buildDot(AnimationController controller) {
    return AnimatedBuilder(
      animation: controller,
      builder: (context, child) {
        return Transform.translate(
          offset: Offset(0, -5 * controller.value),
          child: Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(
              color: widget.dotColor.withValues(alpha: 0.5 + (0.5 * controller.value)),
              shape: BoxShape.circle,
            ),
          ),
        );
      },
    );
  }
}

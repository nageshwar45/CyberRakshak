import 'package:flutter/material.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';

class AppGuideOverlay extends StatefulWidget {
  final Function(BuildContext) onFinish;
  const AppGuideOverlay({super.key, required this.onFinish});

  @override
  State<AppGuideOverlay> createState() => _AppGuideOverlayState();
}

class _AppGuideOverlayState extends State<AppGuideOverlay> with TickerProviderStateMixin {
  int _currentStep = 0;
  final PageController _pageController = PageController();
  late AnimationController _pulseController;

  @override
  void initState() {
    super.initState();
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1500),
    )..repeat(reverse: true);
  }

  @override
  void dispose() {
    _pulseController.dispose();
    _pageController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final s = S.of(context);
    final theme = Theme.of(context);
    
    final List<Map<String, dynamic>> steps = [
      {
        'title': s.guide1Title,
        'desc': s.guide1Desc,
        'icon': Icons.security_rounded,
        'color': const Color(0xFF4CAF50),
      },
      {
        'title': s.guide2Title,
        'desc': s.guide2Desc,
        'icon': Icons.upload_file_rounded,
        'color': const Color(0xFF3FA9F5),
      },
      {
        'title': s.guide3Title,
        'desc': s.guide3Desc,
        'icon': Icons.link_rounded,
        'color': const Color(0xFFFF9800),
      },
      {
        'title': s.guide4Title,
        'desc': s.guide4Desc,
        'icon': Icons.biotech_rounded,
        'color': const Color(0xFF673AB7),
      },
      {
        'title': s.guide5Title,
        'desc': s.guide5Desc,
        'icon': Icons.palette_rounded,
        'color': const Color(0xFFE91E63),
      },
    ];

    return Scaffold(
      backgroundColor: Colors.black.withValues(alpha: 0.92),
      body: Stack(
        children: [
          PageView.builder(
            controller: _pageController,
            onPageChanged: (index) => setState(() => _currentStep = index),
            itemCount: steps.length,
            itemBuilder: (context, index) {
              final step = steps[index];
              return AnimatedSwitcher(
                duration: const Duration(milliseconds: 600),
                transitionBuilder: (Widget child, Animation<double> animation) {
                  return FadeTransition(
                    opacity: animation,
                    child: SlideTransition(
                      position: Tween<Offset>(
                        begin: const Offset(0.2, 0.0),
                        end: Offset.zero,
                      ).animate(animation),
                      child: child,
                    ),
                  );
                },
                child: Center(
                  key: ValueKey('step_$index'),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 40),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        ScaleTransition(
                          scale: Tween<double>(begin: 1.0, end: 1.15).animate(
                            CurvedAnimation(parent: _pulseController, curve: Curves.easeInOut),
                          ),
                          child: Container(
                            padding: const EdgeInsets.all(35),
                            decoration: BoxDecoration(
                              color: step['color'].withOpacity(0.15),
                              shape: BoxShape.circle,
                              boxShadow: [
                                BoxShadow(
                                  color: step['color'].withOpacity(0.3),
                                  blurRadius: 40,
                                  spreadRadius: 5,
                                ),
                              ],
                              border: Border.all(color: step['color'].withOpacity(0.4), width: 3),
                            ),
                            child: Icon(step['icon'], color: step['color'], size: 90),
                          ),
                        ),
                        const SizedBox(height: 50),
                        Text(
                          step['title'],
                          textAlign: TextAlign.center,
                          style: const TextStyle(
                            color: Colors.white, 
                            fontSize: 32, 
                            fontWeight: FontWeight.w900,
                            letterSpacing: 1.2,
                          ),
                        ),
                        const SizedBox(height: 25),
                        Text(
                          step['desc'],
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            color: Colors.white.withValues(alpha: 0.75), 
                            fontSize: 17, 
                            height: 1.6,
                            fontWeight: FontWeight.w400,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              );
            },
          ),
          
          // Custom Navigation Bottom Bar
          Positioned(
            bottom: 60,
            left: 30,
            right: 30,
            child: EntranceFader(
              delay: const Duration(milliseconds: 1000),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  if (_currentStep > 0)
                    TextButton(
                      onPressed: () => _pageController.previousPage(
                        duration: const Duration(milliseconds: 500), 
                        curve: Curves.easeOutQuart,
                      ),
                      child: Text(s.previous, style: const TextStyle(color: Colors.white54, fontWeight: FontWeight.bold)),
                    )
                  else
                    const SizedBox(width: 60),
                  
                  // Indicators
                  Row(
                    children: List.generate(steps.length, (index) => AnimatedContainer(
                      duration: const Duration(milliseconds: 300),
                      width: _currentStep == index ? 24 : 8,
                      height: 8,
                      margin: const EdgeInsets.symmetric(horizontal: 4),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        color: _currentStep == index ? theme.primaryColor : Colors.white24,
                      ),
                    )),
                  ),
                  
                  ResponsiveButton(
                    onTap: () {
                      if (_currentStep < steps.length - 1) {
                        _pageController.nextPage(
                          duration: const Duration(milliseconds: 500), 
                          curve: Curves.easeOutQuart,
                        );
                      } else {
                        widget.onFinish(context);
                      }
                    },
                    child: Container(
                      padding: const EdgeInsets.symmetric(horizontal: 30, vertical: 14),
                      decoration: BoxDecoration(
                        color: theme.primaryColor,
                        borderRadius: BorderRadius.circular(30),
                        boxShadow: [
                          BoxShadow(
                            color: theme.primaryColor.withValues(alpha: 0.4),
                            blurRadius: 15,
                            offset: const Offset(0, 5),
                          ),
                        ],
                      ),
                      child: Text(
                        _currentStep == steps.length - 1 ? s.finish.toUpperCase() : s.next.toUpperCase(),
                        style: const TextStyle(color: Colors.white, fontWeight: FontWeight.w900, letterSpacing: 1),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          
          // Skip Button with background
          Positioned(
            top: 60,
            right: 20,
            child: EntranceFader(
              delay: const Duration(milliseconds: 500),
              child: TextButton(
                onPressed: () => widget.onFinish(context),
                style: TextButton.styleFrom(
                  backgroundColor: Colors.white.withValues(alpha: 0.05),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                ),
                child: const Text("SKIP", style: TextStyle(color: Colors.white60, fontWeight: FontWeight.w800, fontSize: 12)),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

import 'package:flutter/material.dart';

class AppUtils {
  // Global Transition for a premium feel
  static Route animatedRoute(Widget page) {
    return PageRouteBuilder(
      pageBuilder: (context, animation, secondaryAnimation) => page,
      transitionsBuilder: (context, animation, secondaryAnimation, child) {
        var curve = Curves.easeInOutQuart;
        
        var fadeTween = Tween<double>(begin: 0.0, end: 1.0).chain(CurveTween(curve: curve));
        var scaleTween = Tween<double>(begin: 0.92, end: 1.0).chain(CurveTween(curve: curve));
        var slideTween = Tween<Offset>(begin: const Offset(0, 0.02), end: Offset.zero).chain(CurveTween(curve: curve));

        return FadeTransition(
          opacity: animation.drive(fadeTween),
          child: ScaleTransition(
            scale: animation.drive(scaleTween),
            child: SlideTransition(
              position: animation.drive(slideTween),
              child: child,
            ),
          ),
        );
      },
      transitionDuration: const Duration(milliseconds: 700),
      reverseTransitionDuration: const Duration(milliseconds: 500),
    );
  }

  // Strict Validation Logic
  static String? validateEmail(String? value) {
    if (value == null || value.isEmpty) return "Email is required";
    final emailRegex = RegExp(r'^[\w-\.]+@([\w-]+\.)+[\w-]{2,4}$');
    if (!emailRegex.hasMatch(value)) return "Enter a valid email address";
    return null;
  }

  static String? validatePhone(String? value) {
    if (value == null || value.isEmpty) return "Phone number is required";
    if (value.length != 10) return "Phone number must be 10 digits";
    if (!RegExp(r'^[0-9]+$').hasMatch(value)) return "Numbers only please";
    return null;
  }

  static String? validatePassword(String? value) {
    if (value == null || value.isEmpty) return "Password is required";
    if (value.length < 6) return "Minimum 6 characters required";
    return null;
  }

  // Shared dynamic background for all screens
  static Widget buildBackground(BuildContext context, {bool forceDark = false}) {
    final isDark = forceDark || Theme.of(context).brightness == Brightness.dark;
    return Container(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: isDark
              ? [const Color(0xFF081B3A), const Color(0xFF020408)]
              : [
                  const Color(0xFFEEF8F1),
                  const Color(0xFFEAF7FF),
                  const Color(0xFFDDEEFF),
                ],
        ),
      ),
    );
  }
}

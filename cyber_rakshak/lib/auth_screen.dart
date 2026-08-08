import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'home_screen.dart';
import 'signup_screen.dart';
import 'app_guide_overlay.dart';
import 'localization.dart';
import 'utils.dart';
import 'animated_button.dart';
import 'entrance_fader.dart';

class AuthScreen extends StatefulWidget {
  const AuthScreen({super.key});

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> with SingleTickerProviderStateMixin {
  final GoogleSignIn _googleSignIn = GoogleSignIn();
  final TextEditingController _emailController = TextEditingController();
  final TextEditingController _passwordController = TextEditingController();
  late AnimationController _logoController;

  @override
  void initState() {
    super.initState();
    _logoController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 2),
    )..repeat(reverse: true);
  }

  @override
  void dispose() {
    _emailController.dispose();
    _passwordController.dispose();
    _logoController.dispose();
    super.dispose();
  }

  Future<void> _handleGoogleSignIn() async {
    try {
      showDialog(
        context: context,
        barrierDismissible: false,
        builder: (context) => const Center(child: CircularProgressIndicator()),
      );

      final GoogleSignInAccount? googleUser = await _googleSignIn.signIn();
      if (googleUser == null) {
        if (mounted) Navigator.pop(context);
        return;
      }

      final GoogleSignInAuthentication googleAuth = await googleUser.authentication;
      final AuthCredential credential = GoogleAuthProvider.credential(
        accessToken: googleAuth.accessToken,
        idToken: googleAuth.idToken,
      );

      final UserCredential userCredential = await FirebaseAuth.instance.signInWithCredential(credential);

      if (userCredential.user != null) {
        final String uid = userCredential.user!.uid;
        final userDocRef = FirebaseFirestore.instance.collection('users').doc(uid);
        
        // Check if user document already exists
        final doc = await userDocRef.get();
        
        if (doc.exists) {
          // Update only login metadata, PRESERVE manually entered data
          await userDocRef.update({
            'lastLogin': FieldValue.serverTimestamp(),
            'authMethod': 'google',
          });
        } else {
          // Create new document only if it doesn't exist
          final String email = userCredential.user!.email ?? "";
          final String defaultUsername = email.isNotEmpty ? email.split('@').first : "User";

          await userDocRef.set({
            'fullName': userCredential.user!.displayName ?? 'Google User',
            'email': email,
            'uid': uid,
            'username': defaultUsername,
            if (userCredential.user!.phoneNumber != null) 'phone': userCredential.user!.phoneNumber,
            'lastLogin': FieldValue.serverTimestamp(),
            'authMethod': 'google',
            'createdAt': FieldValue.serverTimestamp(),
          });
        }
      }

      if (!mounted) return;
      Navigator.pop(context); // Dismiss loading
      
      final prefs = await SharedPreferences.getInstance();
      final bool hasSeenGuide = prefs.getBool('has_seen_guide_v1') ?? false;

      if (!hasSeenGuide) {
        if (!context.mounted) return;
        Navigator.pushReplacement(
          context,
          AppUtils.animatedRoute(AppGuideOverlay(onFinish: (overlayContext) async {
            final internalPrefs = await SharedPreferences.getInstance();
            await internalPrefs.setBool('has_seen_guide_v1', true);
            if (overlayContext.mounted) {
              Navigator.pushReplacement(
                overlayContext,
                AppUtils.animatedRoute(HomeScreen(title: S.of(overlayContext).appTitle)),
              );
            }
          })),
        );
      } else {
        if (!context.mounted) return;
        Navigator.pushReplacement(
          context,
          AppUtils.animatedRoute(HomeScreen(title: S.of(context).appTitle)),
        );
      }
    } catch (error) {
      if (mounted) {
        Navigator.pop(context); // Dismiss loading
        String errorMsg = "Google Sign-In failed";
        if (error is FirebaseException) {
          errorMsg = error.message ?? errorMsg;
        } else if (error.toString().contains("PlatformException(10,")) {
          errorMsg = "Config Error (10): Please add your SHA-1 key to Firebase.";
        } else if (error.toString().contains("PlatformException(12500,")) {
          errorMsg = "Sign-In Error (12500): Check your Firebase console configuration.";
        } else {
          errorMsg = "$errorMsg: $error";
        }
        
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(errorMsg), backgroundColor: Colors.redAccent, duration: const Duration(seconds: 5)),
        );
      }
    }
  }

  Future<void> _handleSignIn() async {
    final s = S.of(context);
    final String emailInput = _emailController.text.trim();
    final String passwordInput = _passwordController.text.trim();

    final emailErr = AppUtils.validateEmail(emailInput);
    final passErr = AppUtils.validatePassword(passwordInput);

    if (emailErr != null || passErr != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(emailErr ?? passErr ?? "Invalid input"),
          backgroundColor: Colors.redAccent,
          behavior: SnackBarBehavior.floating,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(15)),
          margin: const EdgeInsets.all(20),
        ),
      );
      return;
    }

    try {
      showDialog(
        context: context,
        barrierDismissible: false,
        builder: (context) => const Center(child: CircularProgressIndicator()),
      );

      // 1. Authenticate first (avoids unauthenticated Firestore permission-denied errors)
      await FirebaseAuth.instance.signInWithEmailAndPassword(
        email: emailInput,
        password: passwordInput,
      );

      if (!mounted) return;
      Navigator.pop(context); // Dismiss loading
      
      final prefs = await SharedPreferences.getInstance();
      final bool hasSeenGuide = prefs.getBool('has_seen_guide_v1') ?? false;

      if (!hasSeenGuide) {
        if (!context.mounted) return;
        Navigator.pushReplacement(
          context,
          AppUtils.animatedRoute(AppGuideOverlay(onFinish: (overlayContext) async {
            final internalPrefs = await SharedPreferences.getInstance();
            await internalPrefs.setBool('has_seen_guide_v1', true);
            if (overlayContext.mounted) {
              Navigator.pushReplacement(
                overlayContext,
                AppUtils.animatedRoute(HomeScreen(title: S.of(overlayContext).appTitle)),
              );
            }
          })),
        );
      } else {
        if (!context.mounted) return;
        Navigator.pushReplacement(
          context,
          AppUtils.animatedRoute(HomeScreen(title: s.appTitle)),
        );
      }
    } on FirebaseAuthException catch (e) {
      if (mounted) {
        Navigator.pop(context); // Dismiss loading
        String message = "Authentication failed";
        if (e.code == 'user-not-found') {
          message = 'No user found for that email.';
        } else if (e.code == 'wrong-password') {
          message = 'Wrong password provided.';
        } else if (e.code == 'invalid-credential') {
          message = 'Invalid email or password.';
        }
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(message), backgroundColor: Colors.redAccent),
        );
      }
    } catch (e) {
      if (mounted) {
        Navigator.pop(context); // Dismiss loading
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text("Error: $e"), backgroundColor: Colors.redAccent),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final s = S.of(context);

    return Scaffold(
      extendBodyBehindAppBar: true,
      resizeToAvoidBottomInset: true,
      body: AnnotatedRegion<SystemUiOverlayStyle>(
        value: SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: isDark ? Brightness.light : Brightness.dark,
        ),
        child: Stack(
          children: [
            Positioned.fill(
              child: AppUtils.buildBackground(context),
            ),

          SafeArea(
            child: SingleChildScrollView(
              physics: const BouncingScrollPhysics(),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 30),
                child: Column(
                  children: [
                    const SizedBox(height: 50),
                    EntranceFader(
                      delay: const Duration(milliseconds: 200),
                      child: AnimatedBuilder(
                        animation: _logoController,
                        builder: (context, child) {
                          return Transform.translate(
                            offset: Offset(0, 10 * _logoController.value),
                            child: child,
                          );
                        },
                        child: Hero(
                          tag: 'auth_logo',
                          child: Image.asset('assets/app_icon-remove.png', width: 100, height: 100, fit: BoxFit.contain),
                        ),
                      ),
                    ),
                    const SizedBox(height: 20),
                    EntranceFader(
                      delay: const Duration(milliseconds: 400),
                      child: Text(
                        s.appTitle,
                        style: const TextStyle(fontSize: 32, fontWeight: FontWeight.bold, letterSpacing: 1.2),
                      ),
                    ),

                    const SizedBox(height: 40),

                    EntranceFader(
                      delay: const Duration(milliseconds: 600),
                      offset: const Offset(0, 40),
                      child: Container(
                        padding: const EdgeInsets.all(22),
                        decoration: BoxDecoration(
                          color: isDark ? const Color(0xFF12151C) : Colors.white,
                          borderRadius: BorderRadius.circular(30),
                          boxShadow: [
                            BoxShadow(color: Colors.black.withValues(alpha: 0.1), blurRadius: 20, offset: const Offset(0, 10)),
                          ],
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            Text(
                              s.welcomeBack,
                              style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                              textAlign: TextAlign.center,
                            ),
                            const SizedBox(height: 25),
                            EntranceFader(delay: const Duration(milliseconds: 700), offset: const Offset(0, 20), child: _buildTextField(_emailController, Icons.email_outlined, s.email, false, isDark)),
                            const SizedBox(height: 12),
                            EntranceFader(delay: const Duration(milliseconds: 900), offset: const Offset(0, 20), child: _buildTextField(_passwordController, Icons.lock_outline, s.password, true, isDark)),
                            const SizedBox(height: 25),
                            EntranceFader(
                              delay: const Duration(milliseconds: 1000),
                              child: ResponsiveButton(
                                onTap: _handleSignIn,
                                child: Container(
                                  width: double.infinity,
                                  padding: const EdgeInsets.symmetric(vertical: 16),
                                  decoration: BoxDecoration(
                                    color: Theme.of(context).primaryColor,
                                    borderRadius: BorderRadius.circular(15),
                                    boxShadow: [
                                      BoxShadow(color: Colors.black.withValues(alpha: 0.1), blurRadius: 8, offset: const Offset(0, 4)),
                                    ],
                                  ),
                                  child: Center(child: Text(s.signIn, style: const TextStyle(color: Colors.white, fontSize: 16, fontWeight: FontWeight.bold))),
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),

                    const SizedBox(height: 30),

                    EntranceFader(
                      delay: const Duration(milliseconds: 800),
                      child: Column(
                        children: [
                          Row(
                            children: [
                              Expanded(child: Divider(color: Colors.grey.withValues(alpha: 0.2))),
                              Padding(
                                padding: const EdgeInsets.symmetric(horizontal: 15),
                                child: Text("OR", style: TextStyle(color: Colors.grey.withValues(alpha: 0.8), fontSize: 10, fontWeight: FontWeight.bold)),
                              ),
                              Expanded(child: Divider(color: Colors.grey.withValues(alpha: 0.2))),
                            ],
                          ),
                          const SizedBox(height: 15),
                          ResponsiveButton(
                            onTap: _handleGoogleSignIn,
                            child: Container(
                              padding: const EdgeInsets.symmetric(vertical: 12),
                              decoration: BoxDecoration(
                                border: Border.all(color: Colors.grey.withValues(alpha: 0.3)),
                                borderRadius: BorderRadius.circular(15),
                              ),
                              child: Row(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  Image.network(
                                    'https://www.gstatic.com/images/branding/product/2x/googleg_48dp.png',
                                    height: 20,
                                    errorBuilder: (context, error, stackTrace) => const Icon(Icons.g_mobiledata_rounded, color: Colors.blue, size: 24),
                                  ),
                                  const SizedBox(width: 12),
                                  Text(s.continueWithGoogle, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13)),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),

                    const SizedBox(height: 30),

                    EntranceFader(
                      delay: const Duration(milliseconds: 1000),
                      child: TextButton(
                        onPressed: () => Navigator.push(
                            context, AppUtils.animatedRoute(const SignUpScreen())
                        ),
                        child: Text(
                          s.dontHaveAccount,
                          style: TextStyle(color: Theme.of(context).primaryColor, fontWeight: FontWeight.bold, fontSize: 14),
                        ),
                      ),
                    ),
                    const SizedBox(height: 100),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    ),);
  }

  Widget _buildTextField(TextEditingController controller, IconData icon, String hint, bool isPassword, bool isDark, {TextInputType inputType = TextInputType.text}) {
    return TextField(
      controller: controller,
      obscureText: isPassword,
      keyboardType: inputType,
      style: TextStyle(color: isDark ? Colors.white : Colors.black87),
      decoration: InputDecoration(
        hintText: hint,
        hintStyle: const TextStyle(fontSize: 14, color: Colors.grey),
        prefixIcon: Icon(icon, color: Colors.grey, size: 22),
        filled: true,
        fillColor: isDark ? Colors.black.withValues(alpha: 0.3) : const Color(0xFFF8FAFF),
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(15), borderSide: BorderSide.none),
        contentPadding: const EdgeInsets.symmetric(vertical: 18),
      ),
    );
  }
}
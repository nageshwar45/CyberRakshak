import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'home_screen.dart';
import 'app_guide_overlay.dart';
import 'localization.dart';
import 'utils.dart';
import 'animated_button.dart';

class SignUpScreen extends StatefulWidget {
  const SignUpScreen({super.key});

  @override
  State<SignUpScreen> createState() => _SignUpScreenState();
}

class _SignUpScreenState extends State<SignUpScreen> {
  final GoogleSignIn _googleSignIn = GoogleSignIn();
  final TextEditingController _nameController = TextEditingController();
  final TextEditingController _emailController = TextEditingController();
  final TextEditingController _phoneController = TextEditingController();
  final TextEditingController _passwordController = TextEditingController();
  final TextEditingController _confirmPasswordController = TextEditingController();

  @override
  void dispose() {
    _nameController.dispose();
    _emailController.dispose();
    _phoneController.dispose();
    _passwordController.dispose();
    _confirmPasswordController.dispose();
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
        // Sync to Firestore
        await FirebaseFirestore.instance.collection('users').doc(userCredential.user!.uid).set({
          'fullName': userCredential.user!.displayName ?? 'Google User',
          'email': userCredential.user!.email,
          'uid': userCredential.user!.uid,
          'lastLogin': FieldValue.serverTimestamp(),
        }, SetOptions(merge: true));
      }

      if (mounted) {
        Navigator.pop(context);
        Navigator.pushReplacement(
          context,
          AppUtils.animatedRoute(const HomeScreen(title: "CyberRakshak")),
        );
      }
    } catch (error) {
      if (mounted) {
        Navigator.pop(context);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text("Google Sign-In failed: $error")),
        );
      }
    }
  }

  Future<void> _handleSignUp() async {
    final s = S.of(context);
    
    // Strict Validation
    final nameInput = _nameController.text.trim();
    final emailInput = _emailController.text.trim();
    final phoneInput = _phoneController.text.trim();
    final passwordInput = _passwordController.text.trim();
    final confirmInput = _confirmPasswordController.text.trim();

    if (nameInput.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Name is required")));
      return;
    }

    final emailErr = AppUtils.validateEmail(emailInput);
    final phoneErr = AppUtils.validatePhone(phoneInput);
    final passErr = AppUtils.validatePassword(passwordInput);

    if (emailErr != null || phoneErr != null || passErr != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(emailErr ?? phoneErr ?? passErr ?? "Invalid input"), backgroundColor: Colors.redAccent),
      );
      return;
    }

    if (passwordInput != confirmInput) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text("Passwords do not match"), backgroundColor: Colors.redAccent),
      );
      return;
    }

    try {
      showDialog(
        context: context,
        barrierDismissible: false,
        builder: (context) => const Center(child: CircularProgressIndicator()),
      );

      // 1. Create Firebase User
      final UserCredential userCredential = await FirebaseAuth.instance.createUserWithEmailAndPassword(
        email: emailInput,
        password: passwordInput,
      );

      // 2. Save Additional Info to Firestore
      if (userCredential.user != null) {
        await FirebaseFirestore.instance.collection('users').doc(userCredential.user!.uid).set({
          'fullName': nameInput,
          'email': emailInput,
          'phone': phoneInput,
          'uid': userCredential.user!.uid,
          'createdAt': FieldValue.serverTimestamp(),
        });
      }

      if (mounted) {
        Navigator.pop(context); // Remove loading
        Navigator.pushReplacement(
          context, 
          AppUtils.animatedRoute(AppGuideOverlay(onFinish: (overlayContext) async {
            final prefs = await SharedPreferences.getInstance();
            await prefs.setBool('has_seen_guide_v1', true);
            if (overlayContext.mounted) {
              Navigator.pushReplacement(
                overlayContext, AppUtils.animatedRoute(HomeScreen(title: S.of(overlayContext).appTitle))
              );
            }
          }))
        );
      }
    } on FirebaseAuthException catch (e) {
      if (mounted) {
        Navigator.pop(context);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.message ?? "Registration failed"), backgroundColor: Colors.redAccent),
        );
      }
    } catch (e) {
      if (mounted) {
        Navigator.pop(context);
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
            // Background Gradient
            Positioned.fill(
              child: AppUtils.buildBackground(context),
            ),
          
            SafeArea(
              child: SingleChildScrollView(
                physics: const BouncingScrollPhysics(),
                padding: const EdgeInsets.symmetric(horizontal: 30, vertical: 20),
                child: Column(
                  children: [
                    const SizedBox(height: 50),
                    // App Branding (Pure background-removed logo)
                    Hero(
                      tag: 'auth_logo',
                      child: Image.asset('assets/app_icon-remove.png', width: 130, height: 130, fit: BoxFit.contain),
                    ),
                    const SizedBox(height: 25),
                    Text(
                      s.createAccount,
                      style: const TextStyle(fontSize: 32, fontWeight: FontWeight.bold, letterSpacing: 1.2),
                    ),
                    Text(
                      s.tagline,
                      textAlign: TextAlign.center,
                      style: const TextStyle(color: Colors.grey, fontSize: 14),
                    ),
                  
                    const SizedBox(height: 40),
                  
                    // Registration Form Card
                    Container(
                      padding: const EdgeInsets.all(25),
                      decoration: BoxDecoration(
                        color: isDark ? const Color(0xFF12151C) : Colors.white,
                        borderRadius: BorderRadius.circular(30),
                        boxShadow: [
                          BoxShadow(
                            color: Colors.black.withValues(alpha: 0.1),
                            blurRadius: 20,
                            offset: const Offset(0, 10),
                          ),
                        ],
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          _buildTextField(_nameController, Icons.person_outline, s.fullName, false, isDark),
                          const SizedBox(height: 15),
                          _buildTextField(_emailController, Icons.email_outlined, s.email, false, isDark),
                          const SizedBox(height: 15),
                          _buildTextField(_phoneController, Icons.phone_android_outlined, s.phone, false, isDark, inputType: TextInputType.phone),
                          const SizedBox(height: 15),
                          _buildTextField(_passwordController, Icons.lock_outline, s.password, true, isDark),
                          const SizedBox(height: 15),
                          _buildTextField(_confirmPasswordController, Icons.lock_reset_outlined, s.confirmPassword, true, isDark),
                        
                          const SizedBox(height: 30),
                        
                          ResponsiveButton(
                            onTap: _handleSignUp,
                            child: Container(
                              width: double.infinity,
                              padding: const EdgeInsets.symmetric(vertical: 16),
                              decoration: BoxDecoration(
                                color: const Color(0xFF4CAF50),
                                borderRadius: BorderRadius.circular(15),
                                boxShadow: [
                                  BoxShadow(color: Colors.black.withValues(alpha: 0.1), blurRadius: 8, offset: const Offset(0, 4)),
                                ],
                              ),
                              child: Center(child: Text(s.signUp, style: const TextStyle(color: Colors.white, fontSize: 16, fontWeight: FontWeight.bold))),
                            ),
                          ),
                        
                          const SizedBox(height: 25),
                        
                          Row(
                            children: [
                              Expanded(child: Divider(color: Colors.grey.withValues(alpha: 0.3))),
                              Padding(
                                padding: const EdgeInsets.symmetric(horizontal: 15),
                                child: Text("OR", style: TextStyle(color: Colors.grey.withValues(alpha: 0.8), fontSize: 12, fontWeight: FontWeight.bold)),
                              ),
                              Expanded(child: Divider(color: Colors.grey.withValues(alpha: 0.3))),
                            ],
                          ),
                        
                          const SizedBox(height: 25),
                        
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
                                    height: 24,
                                    errorBuilder: (context, error, stackTrace) => const Icon(Icons.g_mobiledata_rounded, color: Colors.blue, size: 30),
                                  ),
                                  const SizedBox(width: 12),
                                  Text(s.continueWithGoogle, style: const TextStyle(fontWeight: FontWeight.bold)),
                                ],
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  
                    const SizedBox(height: 30),
                  
                    TextButton(
                      onPressed: () => Navigator.pop(context),
                      child: Text(
                        s.alreadyHaveAccount,
                        style: const TextStyle(color: Color(0xFF3FA9F5), fontWeight: FontWeight.bold),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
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

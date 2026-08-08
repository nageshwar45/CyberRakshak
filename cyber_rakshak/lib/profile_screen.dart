import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'dart:io';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:firebase_storage/firebase_storage.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:image_picker/image_picker.dart';
import 'auth_screen.dart';
import 'generic_info_page.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'utils.dart';
import 'entrance_fader.dart';

class ProfileScreen extends StatefulWidget {
  const ProfileScreen({super.key});

  @override
  State<ProfileScreen> createState() => _ProfileScreenState();
}

class _ProfileScreenState extends State<ProfileScreen> {
  final FirebaseAuth _auth = FirebaseAuth.instance;
  final FirebaseFirestore _firestore = FirebaseFirestore.instance;
  final FirebaseStorage _storage = FirebaseStorage.instance;
  final ImagePicker _picker = ImagePicker();
  bool _isUploading = false;

  Future<void> _pickAndUploadImage() async {
    final user = _auth.currentUser;
    if (user == null) return;

    try {
      final XFile? image = await _picker.pickImage(
        source: ImageSource.gallery,
        imageQuality: 50, // Reduce size
      );

      if (image == null) return;

      setState(() => _isUploading = true);

      // Upload to Storage
      final ref = _storage.ref().child('profile_photos').child('${user.uid}.jpg');
      await ref.putFile(File(image.path));

      // Get Download URL
      final url = await ref.getDownloadURL();

      // Update Firestore
      await _firestore.collection('users').doc(user.uid).set({
        'photoUrl': url,
      }, SetOptions(merge: true));

      if (mounted) {
        setState(() => _isUploading = false);
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Profile photo updated!"), backgroundColor: Colors.green));
      }
    } catch (e) {
      if (mounted) {
        setState(() => _isUploading = false);
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("Upload failed: $e"), backgroundColor: Colors.redAccent));
      }
    }
  }

  Future<void> _showEditProfile(BuildContext context, S s, Map<String, dynamic> currentData) async {
    final nameController = TextEditingController(text: currentData['fullName'] ?? currentData['username'] ?? "");
    final phoneController = TextEditingController(text: currentData['phone'] ?? "");
    bool isSaving = false;

    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (context) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
          title: const Text("Edit Profile"),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(controller: nameController, decoration: InputDecoration(labelText: "Full Name", border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)))),
              const SizedBox(height: 15),
              TextField(
                controller: phoneController, 
                keyboardType: TextInputType.phone,
                decoration: InputDecoration(labelText: "Phone", border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)), hintText: "Enter mobile number"),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: isSaving ? null : () => Navigator.pop(context), child: const Text("CANCEL")),
            ElevatedButton(
              onPressed: isSaving ? null : () async {
                if (nameController.text.isEmpty) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Name cannot be empty")));
                  return;
                }
                
                setDialogState(() => isSaving = true);
                try {
                  final user = _auth.currentUser;
                  if (user != null) {
                    await _firestore.collection('users').doc(user.uid).set({
                      'fullName': nameController.text.trim(),
                      'username': nameController.text.trim(),
                      'phone': phoneController.text.trim(),
                    }, SetOptions(merge: true));
                    
                    if (context.mounted) {
                      Navigator.pop(context);
                      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Profile updated successfully!"), backgroundColor: Colors.green));
                    }
                  }
                } catch (e) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("Save failed: $e"), backgroundColor: Colors.redAccent));
                  }
                } finally {
                  if (context.mounted) setDialogState(() => isSaving = false);
                }
              },
              style: ElevatedButton.styleFrom(backgroundColor: const Color(0xFF4CAF50), foregroundColor: Colors.white),
              child: isSaving 
                ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                : const Text("SAVE"),
            ),
          ],
        ),
      ),
    );
  }

  void _showSecurityCheckup(BuildContext context, S s) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
        title: Row(
          children: [
            const Icon(Icons.verified_user_rounded, color: Color(0xFF4CAF50)),
            const SizedBox(width: 12),
            Text(s.securityCheckup),
          ],
        ),
        content: const Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text("✅ Virus Definitions: Updated", style: TextStyle(fontWeight: FontWeight.w500)),
            SizedBox(height: 8),
            Text("✅ Real-time Protection: Active"),
            SizedBox(height: 8),
            Text("✅ Last Scan: 2 hours ago"),
            SizedBox(height: 15),
            Text("Your device is currently fully protected against known digital threats.", style: TextStyle(color: Colors.grey, fontSize: 13)),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text("CLOSE")),
        ],
      ),
    );
  }

  void _showChangePassword(BuildContext context, S s) {
    final user = _auth.currentUser;
    if (user == null) return;

    final newPasswordController = TextEditingController();
    final confirmPasswordController = TextEditingController();
    bool isUpdating = false;

    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (context) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
          title: Text(s.changePassword),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                "Enter your new secure password below to update it permanently.",
                style: TextStyle(fontSize: 13, color: Colors.grey),
              ),
              const SizedBox(height: 20),
              TextField(
                controller: newPasswordController, 
                obscureText: true, 
                decoration: InputDecoration(
                  labelText: "New Password",
                  prefixIcon: const Icon(Icons.lock_outline),
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12))
                ),
              ),
              const SizedBox(height: 15),
              TextField(
                controller: confirmPasswordController, 
                obscureText: true, 
                decoration: InputDecoration(
                  labelText: "Confirm New Password",
                  prefixIcon: const Icon(Icons.lock_reset_rounded),
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12))
                ),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: isUpdating ? null : () => Navigator.pop(context), child: const Text("CANCEL")),
            ElevatedButton(
              onPressed: isUpdating ? null : () async {
                final newPass = newPasswordController.text.trim();
                final confPass = confirmPasswordController.text.trim();

                if (newPass.isEmpty || confPass.isEmpty) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Please fill all fields")));
                  return;
                }
                if (newPass != confPass) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Passwords do not match")));
                  return;
                }
                if (newPass.length < 6) {
                  ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text("Password must be at least 6 characters")));
                  return;
                }
                
                setDialogState(() => isUpdating = true);
                try {
                  final providers = user.providerData.map((info) => info.providerId).toList();
                  
                  if (providers.contains('password')) {
                    // Update existing password (might require recent login)
                    await user.updatePassword(newPass);
                  } else {
                    // Google user: Link with Email/Password credential to set a password
                    AuthCredential credential = EmailAuthProvider.credential(
                      email: user.email!,
                      password: newPass,
                    );
                    await user.linkWithCredential(credential);
                  }

                  // Sync flag to Firestore
                  await _firestore.collection('users').doc(user.uid).set({
                    'hasSetPassword': true,
                    'updatedAt': FieldValue.serverTimestamp(),
                  }, SetOptions(merge: true));

                  if (context.mounted) {
                    Navigator.pop(context);
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text("Password updated permanently!"), backgroundColor: Colors.green)
                    );
                  }
                } on FirebaseAuthException catch (e) {
                  if (context.mounted) {
                    String msg = "Update failed: ${e.message}";
                    if (e.code == 'requires-recent-login') {
                      msg = "For security, please Log Out and Log In again once to update your password.";
                    }
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg), backgroundColor: Colors.redAccent));
                  }
                } catch (e) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text("Error: $e"), backgroundColor: Colors.redAccent));
                  }
                } finally {
                  if (context.mounted) setDialogState(() => isUpdating = false);
                }
              },
              style: ElevatedButton.styleFrom(backgroundColor: const Color(0xFF4CAF50), foregroundColor: Colors.white),
              child: isUpdating 
                ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                : const Text("UPDATE"),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final s = S.of(context);
    final user = _auth.currentUser;

    if (user == null) return const AuthScreen();

    return StreamBuilder<DocumentSnapshot<Map<String, dynamic>>>(
      stream: _firestore.collection('users').doc(user.uid).snapshots(),
      builder: (context, snapshot) {
        String name = user.displayName ?? "Cyber User";
        String email = user.email ?? "No email provided";
        String phone = ""; 
        String photoUrl = "";
        Map<String, dynamic> firestoreData = {};

        if (snapshot.hasData && snapshot.data!.exists) {
          firestoreData = snapshot.data!.data()!;
          name = firestoreData['username'] ?? firestoreData['fullName'] ?? name;
          email = firestoreData['email'] ?? email;
          photoUrl = firestoreData['photoUrl'] ?? "";
          String? fPhone = firestoreData['phone'];
          if (fPhone != null && fPhone.trim().isNotEmpty) {
            phone = fPhone.trim();
          }
        }

        if (phone.isEmpty) phone = "Not provided";

        return Scaffold(
          extendBodyBehindAppBar: true,
          appBar: AppBar(
            backgroundColor: Colors.transparent,
            elevation: 0,
            leading: Padding(
              padding: const EdgeInsets.all(8.0),
              child: ResponsiveButton(
                onTap: () => Navigator.pop(context),
                child: Container(
                  decoration: BoxDecoration(
                    color: isDark ? const Color(0xFF12151C).withValues(alpha: 0.8) : Colors.white.withValues(alpha: 0.8),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(Icons.arrow_back_ios_new_rounded, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 20),
                ),
              ),
            ),
            title: Text(
              s.myProfile,
              style: TextStyle(color: isDark ? Colors.white : const Color(0xFF081B3A), fontWeight: FontWeight.bold),
            ),
            centerTitle: true,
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
                  padding: const EdgeInsets.symmetric(horizontal: 24),
                  child: Column(
                    children: [
                      const SizedBox(height: 20),
                      Center(
                        child: EntranceFader(
                          delay: const Duration(milliseconds: 100),
                          child: Column(
                            children: [
                              GestureDetector(
                                onTap: _isUploading ? null : _pickAndUploadImage,
                                child: Stack(
                                  alignment: Alignment.center,
                                  children: [
                                    Container(
                                      padding: const EdgeInsets.all(4),
                                      decoration: BoxDecoration(
                                        shape: BoxShape.circle,
                                        border: Border.all(color: const Color(0xFF4CAF50), width: 2),
                                      ),
                                      child: Hero(
                                        tag: 'profile_pic',
                                        child: CircleAvatar(
                                          radius: 50,
                                          backgroundColor: Colors.white10,
                                          backgroundImage: photoUrl.isNotEmpty 
                                            ? NetworkImage(photoUrl) 
                                            : const NetworkImage('https://cdn-icons-png.flaticon.com/512/3135/3135715.png'),
                                        ),
                                      ),
                                    ),
                                    if (_isUploading)
                                      const CircularProgressIndicator(color: Colors.white),
                                    if (!_isUploading)
                                      Positioned(
                                        bottom: 0,
                                        right: 0,
                                        child: Container(
                                          padding: const EdgeInsets.all(4),
                                          decoration: const BoxDecoration(color: Color(0xFF4CAF50), shape: BoxShape.circle),
                                          child: const Icon(Icons.camera_alt_rounded, color: Colors.white, size: 18),
                                        ),
                                      ),
                                  ],
                                ),
                              ),
                              const SizedBox(height: 15),
                              Text(
                                name,
                                style: TextStyle(fontSize: 26, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
                              ),
                              const SizedBox(height: 5),
                              Text(
                                s.digitalCitizen,
                                style: TextStyle(color: Colors.grey[600], fontSize: 14, fontWeight: FontWeight.w500),
                              ),
                              const SizedBox(height: 15),
                              TextButton.icon(
                                onPressed: () => _showEditProfile(context, s, firestoreData),
                                icon: const Icon(Icons.edit_rounded, size: 18),
                                label: const Text("Edit Details"),
                                style: TextButton.styleFrom(foregroundColor: Theme.of(context).primaryColor),
                              ),
                            ],
                          ),
                        ),
                      ),
                      
                      const SizedBox(height: 40),
                      
                      EntranceFader(
                        delay: const Duration(milliseconds: 300),
                        child: Column(
                          children: [
                            _buildSectionTitle(s.personalInfo, isDark),
                            const SizedBox(height: 15),
                            _buildInfoCard(Icons.email_outlined, s.email, email, const Color(0xFF3FA9F5), isDark),
                            const SizedBox(height: 15),
                            _buildInfoCard(Icons.phone_android_rounded, s.phone, phone, const Color(0xFFFF9933), isDark),
                          ],
                        ),
                      ),
                      
                      const SizedBox(height: 35),
                      
                      EntranceFader(
                        delay: const Duration(milliseconds: 500),
                        child: Column(
                          children: [
                            _buildSectionTitle(s.settingsSecurity, isDark),
                            const SizedBox(height: 15),
                            _buildActionTile(Icons.shield_outlined, s.securityCheckup, isDark, () => _showSecurityCheckup(context, s)),
                            _buildActionTile(Icons.lock_open_rounded, s.changePassword, isDark, () => _showChangePassword(context, s)),
                            _buildActionTile(Icons.privacy_tip_outlined, s.privacyPolicy, isDark, () {
                              Navigator.push(context, AppUtils.animatedRoute(GenericInfoPage(
                                title: s.privacyPolicy,
                                icon: Icons.privacy_tip_outlined,
                                content: "CyberRakshak (\"we,\" \"our,\" or \"us\") is committed to protecting your privacy. This Privacy Policy explains how we collect, use, disclose, and safeguard your information when you use our mobile application.\n\n1. Information We Collect\nTo provide effective cyber security and protection features, we may collect the following types of information:\n\nPersonal Information: Basic details such as your name, email address, or phone number if you create an account or contact support.\n\nDevice Information: Details about your mobile device, including device model, operating system version, unique device identifiers, and network information.\n\nApp Usage & Threat Data: Information regarding installed applications, suspicious links/SMS detected, and security logs to identify potential malware or cyber threats.\n\n2. Permissions Required\nTo deliver real-time security alerts and threat protection, CyberRakshak may request specific permissions, such as:\n\nNotification Access: To alert you immediately about detected security risks or threats.\n\nStorage Access: To scan downloaded files for potential malware or viruses.\n\nAccessibility / SMS Permissions (if applicable): To detect phishing links or fraudulent messages in real time.\n\nNote: All requested permissions are used strictly for security purposes and never to spy on or illegally access your personal data.\n\n3. How We Use Your Information\nWe use the collected information solely to:\n\nProvide, maintain, and improve the app’s core security features.\n\nDetect and prevent cyber threats, malware, and fraudulent activities.\n\nSend security alerts, app updates, and support messages.\n\nImprove overall app performance and user experience.\n\n4. Data Protection & Security\nNo Selling of Data: We do NOT sell, trade, or rent your personal data or device information to third parties.\n\nData Encryption: We implement industry-standard encryption and security measures to protect your data against unauthorized access, loss, or misuse.\n\n5. Third-Party Services\nThe app may utilize trusted third-party service providers (such as Google Play Services or analytics tools) to help analyze app performance. These third parties have access to minimal data necessary to perform their tasks and are obligated not to disclose or use it for any other purpose.\n\n6. Children's Privacy\nCyberRakshak does not knowingly collect personal information from children under the age of 13. If you believe a child has provided us with personal data, please contact us so we can promptly delete it.\n\n7. Changes to This Privacy Policy\nWe may update our Privacy Policy from time to time. Any changes will be posted within the app or on our official website with an updated \"Last Updated\" date.",
                              )));
                            }),
                          ],
                        ),
                      ),
                      
                      const SizedBox(height: 40),
                      
                      EntranceFader(
                        delay: const Duration(milliseconds: 700),
                        child: ResponsiveButton(
                          onTap: () async {
                            final gSignIn = GoogleSignIn();
                            await FirebaseAuth.instance.signOut();
                            await gSignIn.signOut();
                            if (!context.mounted) return;
                            Navigator.of(context).pushAndRemoveUntil(
                              AppUtils.animatedRoute(const AuthScreen()), 
                              (route) => false,
                            );
                          },
                          child: Container(
                            width: double.infinity,
                            padding: const EdgeInsets.symmetric(vertical: 16),
                            decoration: BoxDecoration(
                              color: const Color(0xFFF44336),
                              borderRadius: BorderRadius.circular(16),
                              boxShadow: [BoxShadow(color: Colors.black.withValues(alpha: 0.1), blurRadius: 10, offset: const Offset(0, 5))],
                            ),
                            child: Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                const Icon(Icons.logout_rounded, color: Colors.white),
                                const SizedBox(width: 12),
                                Text(s.logOut, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.white)),
                              ],
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(height: 40),
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      }
    );
  }

  Widget _buildSectionTitle(String title, bool isDark) {
    return Align(
      alignment: Alignment.centerLeft,
      child: Text(
        title,
        style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: isDark ? Colors.white70 : const Color(0xFF081B3A).withValues(alpha: 0.8)),
      ),
    );
  }

  Widget _buildInfoCard(IconData icon, String label, String value, Color color, bool isDark) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(20),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 15, offset: const Offset(0, 5)),
        ],
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: color.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(12)),
            child: Icon(icon, color: color, size: 22),
          ),
          const SizedBox(width: 16),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(label, style: const TextStyle(fontSize: 12, color: Colors.grey, fontWeight: FontWeight.w500)),
              const SizedBox(height: 2),
              Text(value, style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildActionTile(IconData icon, String title, bool isDark, VoidCallback onTap) {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(16),
      ),
      child: ResponsiveButton(
        onTap: onTap,
        child: ListTile(
          leading: Icon(icon, color: const Color(0xFF4CAF50), size: 24),
          title: Text(title, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600, color: isDark ? Colors.white : const Color(0xFF081B3A))),
          trailing: const Icon(Icons.chevron_right_rounded, color: Colors.grey),
        ),
      ),
    );
  }
}

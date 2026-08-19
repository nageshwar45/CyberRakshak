import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'scan_page.dart';
import 'phishing_page.dart';
import 'profile_screen.dart';
import 'notification_screen.dart';
import 'settings_page.dart';
import 'feedback_page.dart';
import 'generic_info_page.dart';
import 'history_page.dart';
import 'cyber_lab_page.dart';
import 'app_guide_overlay.dart';
import 'auth_screen.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'utils.dart';
import 'entrance_fader.dart';
import 'scan_history_service.dart';
import 'chatbot_page.dart';

import 'dart:async';
import 'package:receive_sharing_intent/receive_sharing_intent.dart';
import 'package:url_launcher/url_launcher.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.title});
  final String title;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _StaticGradientBackground extends StatelessWidget {
  const _StaticGradientBackground();

  @override
  Widget build(BuildContext context) {
    return AppUtils.buildBackground(context);
  }
}

class _HomeScreenState extends State<HomeScreen> with SingleTickerProviderStateMixin {
  int _selectedIndex = 0;
  late AnimationController _logoController;
  final ScrollController _scrollController = ScrollController();
  StreamSubscription? _intentDataStreamSubscription;

  // Real scan statistics from persistent storage
  int _totalScans = 0;
  int _threatsFound = 0;
  int _safeApps = 0;

  @override
  void initState() {
    super.initState();
    _logoController = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 2),
    )..repeat(reverse: true);

    // Load real scan stats from persistent storage
    _loadScanStats();

    _initSharingIntent();

    // Auto-scroll effect after entrance animations
    _triggerAutoScroll();
  }

  Future<void> _loadScanStats() async {
    final stats = await ScanHistoryService.getStats();
    if (mounted) {
      setState(() {
        _totalScans = stats['total_scans'] ?? 0;
        _threatsFound = stats['threats_found'] ?? 0;
        _safeApps = stats['safe_apps'] ?? 0;
      });
    }
  }

  void _triggerAutoScroll() {
    // Wait 5 seconds after entrance animations are likely finished
    Future.delayed(const Duration(milliseconds: 5000), () {
      if (mounted && _scrollController.hasClients) {
        _scrollController.animateTo(
          500, // Scroll down to show Overview and Quick Access
          duration: const Duration(milliseconds: 1500), 
          curve: Curves.easeInOutQuart,
        ).then((_) {
          // Stay at the bottom for 1.5 seconds so user can see content
          Future.delayed(const Duration(milliseconds: 1500), () {
            if (mounted && _scrollController.hasClients) {
              // Smoothly return back to top
              _scrollController.animateTo(
                0,
                duration: const Duration(milliseconds: 1500),
                curve: Curves.easeInOutQuart,
              );
            }
          });
        });
      }
    });
  }
  void _initSharingIntent() {
    // For sharing files coming from outside the app while the app is in the memory
    _intentDataStreamSubscription = ReceiveSharingIntent.instance.getMediaStream().listen((List<SharedMediaFile> value) {
      _handleSharedFiles(value);
    }, onError: (err) {
      print("getIntentDataStream error: $err");
    });

    // For sharing files coming from outside the app while the app is closed
    ReceiveSharingIntent.instance.getInitialMedia().then((List<SharedMediaFile> value) {
      _handleSharedFiles(value);
      ReceiveSharingIntent.instance.reset();
    });
  }

  void _handleSharedFiles(List<SharedMediaFile> files) {
    if (files.isEmpty) return;
    
    String path = files.first.path;
    
    if (path.toLowerCase().endsWith('.apk') || files.first.mimeType?.contains('vnd.android.package-archive') == true) {
      _showIntentActionBottomSheet(path);
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Only APK files are supported for Threat Detection and CyberLab.')),
      );
    }
  }

  void _showIntentActionBottomSheet(String apkPath) {
    showModalBottomSheet(
      context: context,
      backgroundColor: Colors.transparent,
      isScrollControlled: true,
      builder: (context) {
        final isDark = Theme.of(context).brightness == Brightness.dark;
        return Container(
          padding: const EdgeInsets.all(24),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(width: 40, height: 5, decoration: BoxDecoration(color: Colors.grey.withValues(alpha: 0.3), borderRadius: BorderRadius.circular(10))),
              const SizedBox(height: 20),
              Text(
                'Open APK with CyberRakshak',
                style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold, color: isDark ? Colors.white : Colors.black87),
              ),
              const SizedBox(height: 10),
              Text(
                'Choose how you want to analyze this file.',
                style: TextStyle(fontSize: 14, color: Colors.grey.shade600),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 30),
              
              Row(
                children: [
                  Expanded(
                    child: InkWell(
                      onTap: () {
                        Navigator.pop(context);
                        Navigator.push(context, AppUtils.animatedRoute(CyberLabPage(initialApkPath: apkPath)));
                      },
                      borderRadius: BorderRadius.circular(20),
                      child: Container(
                        padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 16),
                        decoration: BoxDecoration(
                          color: const Color(0xFF3FA9F5).withValues(alpha: 0.1),
                          borderRadius: BorderRadius.circular(20),
                          border: Border.all(color: const Color(0xFF3FA9F5).withValues(alpha: 0.3)),
                        ),
                        child: const Column(
                          children: [
                            Icon(Icons.psychology_rounded, color: Color(0xFF3FA9F5), size: 48),
                            SizedBox(height: 12),
                            Text('CyberLab', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16, color: Color(0xFF3FA9F5))),
                            SizedBox(height: 4),
                            Text('AI Deep Analysis', style: TextStyle(fontSize: 12, color: Colors.grey), textAlign: TextAlign.center),
                          ],
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: InkWell(
                      onTap: () {
                        Navigator.pop(context);
                        Navigator.push(context, AppUtils.animatedRoute(ScanPage(initialApkPath: apkPath)));
                      },
                      borderRadius: BorderRadius.circular(20),
                      child: Container(
                        padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 16),
                        decoration: BoxDecoration(
                          color: const Color(0xFF4CAF50).withValues(alpha: 0.1),
                          borderRadius: BorderRadius.circular(20),
                          border: Border.all(color: const Color(0xFF4CAF50).withValues(alpha: 0.3)),
                        ),
                        child: const Column(
                          children: [
                            Icon(Icons.security_rounded, color: Color(0xFF4CAF50), size: 48),
                            SizedBox(height: 12),
                            Text('Threat Detection', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16, color: Color(0xFF4CAF50)), textAlign: TextAlign.center),
                            SizedBox(height: 4),
                            Text('Quick Malware Scan', style: TextStyle(fontSize: 12, color: Colors.grey), textAlign: TextAlign.center),
                          ],
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 20),
            ],
          ),
        );
      },
    );
  }

  @override
  void dispose() {
    _intentDataStreamSubscription?.cancel();
    _logoController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final s = S.of(context);

    return PopScope(
      canPop: false,
      onPopInvoked: (bool didPop) {
        if (didPop) return;

        if (_selectedIndex != 0) {
          setState(() {
            _selectedIndex = 0;
          });
        } else {
          SystemNavigator.pop();
        }
      },
      child: AnnotatedRegion<SystemUiOverlayStyle>(
        value: SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: isDark ? Brightness.light : Brightness.dark,
        ),
        child: Stack(
          children: [
            Scaffold(
              extendBody: true,
              extendBodyBehindAppBar: true,
              drawer: _buildSideDrawer(isDark, s),
              body: AnimatedSwitcher(
                duration: const Duration(milliseconds: 600),
                switchInCurve: Curves.easeOutQuart,
                switchOutCurve: Curves.easeInQuart,
                transitionBuilder: (Widget child, Animation<double> animation) {
                  return FadeTransition(
                    opacity: animation,
                    child: ScaleTransition(
                      scale: Tween<double>(begin: 0.95, end: 1.0).animate(animation),
                      child: child,
                    ),
                  );
                },
                child: _selectedIndex == 0
                    ? Stack(
                  key: const ValueKey(0),
                  children: [
                    const Positioned.fill(
                      child: RepaintBoundary(child: _StaticGradientBackground()),
                    ),

                    SafeArea(
                      child: SingleChildScrollView(
                        controller: _scrollController,
                        physics: const BouncingScrollPhysics(),
                        padding: const EdgeInsets.symmetric(horizontal: 20),
                        child: RepaintBoundary(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const SizedBox(height: 5),
                              EntranceFader(
                                delay: const Duration(milliseconds: 400),
                                duration: const Duration(milliseconds: 1000),
                                child: _buildHeader(isDark),
                              ),
                              const SizedBox(height: 10),
                              _buildWelcomeGreeting(isDark),
                              const SizedBox(height: 10),
                              _buildCentralLogo(),
                              const SizedBox(height: 15),
                              EntranceFader(
                                delay: const Duration(milliseconds: 800),
                                duration: const Duration(milliseconds: 1000),
                                child: _buildSectionHeader(s.overview, s.viewAll, isDark),
                              ),
                              const SizedBox(height: 8),
                              EntranceFader(
                                delay: const Duration(milliseconds: 1000),
                                duration: const Duration(milliseconds: 1200),
                                child: _buildOverviewGrid(isDark, s),
                              ),
                              const SizedBox(height: 30),
                              EntranceFader(
                                delay: const Duration(milliseconds: 1200),
                                duration: const Duration(milliseconds: 1200),
                                child: _buildQuickAccessSection(isDark, s),
                              ),
                              const SizedBox(height: 30),
                              EntranceFader(
                                delay: const Duration(milliseconds: 1400),
                                duration: const Duration(milliseconds: 1200),
                                child: _buildSecurityTipsSection(isDark, s),
                              ),
                              const SizedBox(height: 120),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ],
                )
                    : CyberLabPage(
                  key: const ValueKey(1),
                  showBackButton: true,
                  onBack: () => setState(() => _selectedIndex = 0),
                ),
              ),
              bottomNavigationBar: _buildBottomNav(isDark, s),
              floatingActionButton: _buildCentralScanButton(),
              floatingActionButtonLocation: FloatingActionButtonLocation.centerDocked,
            ),
            if (_selectedIndex == 0)
              Positioned(
                right: 20,
                bottom: 100, // Above bottom nav
                child: EntranceFader(
                  delay: const Duration(milliseconds: 1500),
                  duration: const Duration(milliseconds: 1000),
                  child: FloatingActionButton(
                    heroTag: 'chatbot_fab',
                    onPressed: () => _navigateToPage(const ChatbotPage()),
                    backgroundColor: Colors.transparent,
                    elevation: 10,
                    child: Container(
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        boxShadow: [
                          BoxShadow(
                            color: const Color(0xFF3FA9F5).withValues(alpha: 0.4),
                            blurRadius: 15,
                            spreadRadius: 2,
                          ),
                        ],
                      ),
                      child: ClipOval(
                        child: Image.asset('assets/chatbot_3d_logo_new.jpg', width: 56, height: 56, fit: BoxFit.cover),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildHeader(bool isDark) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Builder(
          builder: (context) => _buildHeaderIcon(Icons.menu_rounded, isDark, onTap: () => Scaffold.of(context).openDrawer()),
        ),
        Row(
          children: [
            _buildHeaderIcon(
              Icons.help_outline_rounded,
              isDark,
              onTap: () => Navigator.push(context, AppUtils.animatedRoute(AppGuideOverlay(onFinish: (overlayContext) => Navigator.pop(overlayContext)))),
            ),
            const SizedBox(width: 15),
            ResponsiveButton(
              onTap: () => _navigateToPage(const NotificationScreen()),
              child: _buildHeaderIcon(Icons.notifications_none_rounded, isDark, hasBadge: true, isInteractive: false),
            ),
          ],
        ),
      ],
    );
  }

  void _showTipDetail(String title, String desc, IconData icon) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
        title: Row(
          children: [
            Icon(icon, color: Theme.of(context).primaryColor),
            const SizedBox(width: 12),
            Expanded(child: Text(title)),
          ],
        ),
        content: Text(desc),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text("OK")),
        ],
      ),
    );
  }

  Widget _buildSecurityTipsSection(bool isDark, S s) {
    final primaryColor = Theme.of(context).primaryColor;

    final List<Map<String, dynamic>> tips = [
      {'title': s.tip1Title, 'desc': s.tip1Desc, 'icon': Icons.system_update_rounded},
      {'title': s.tip2Title, 'desc': s.tip2Desc, 'icon': Icons.password_rounded},
      {'title': s.tip3Title, 'desc': s.tip3Desc, 'icon': Icons.security_rounded},
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(s.securityTips, style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
                Text(s.tipsTagline, style: TextStyle(fontSize: 12, color: Colors.grey[600])),
              ],
            ),
          ],
        ),
        const SizedBox(height: 20),
        SizedBox(
          height: 175, // Increased height to prevent overflow in localized languages
          child: ListView.builder(
            scrollDirection: Axis.horizontal,
            physics: const BouncingScrollPhysics(),
            itemCount: tips.length,
            itemBuilder: (context, index) {
              return ResponsiveButton(
                onTap: () => _showTipDetail(tips[index]['title'], tips[index]['desc'], tips[index]['icon']),
                child: Container(
                  width: 200,
                  margin: const EdgeInsets.only(right: 15),
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: isDark ? const Color(0xFF12151C) : Colors.white,
                    borderRadius: BorderRadius.circular(24),
                    boxShadow: [
                      BoxShadow(color: Colors.black.withValues(alpha: 0.05), blurRadius: 10, offset: const Offset(0, 4)),
                    ],
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Container(
                        padding: const EdgeInsets.all(8),
                        decoration: BoxDecoration(
                          color: primaryColor.withValues(alpha: 0.1),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Icon(tips[index]['icon'], color: primaryColor, size: 20),
                      ),
                      const SizedBox(height: 12),
                      Text(
                        tips[index]['title'],
                        style: TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.bold,
                          color: isDark ? Colors.white : const Color(0xFF081B3A),
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        tips[index]['desc'],
                        style: const TextStyle(fontSize: 11, color: Colors.grey),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  void _navigateToPage(Widget page) {
    Navigator.push(context, AppUtils.animatedRoute(page));
  }

  Widget _buildHeaderIcon(IconData icon, bool isDark, {bool hasBadge = false, bool isInteractive = true, VoidCallback? onTap}) {
    final primaryColor = isDark ? Colors.white : Theme.of(context).primaryColor;
    Widget content = Container(
      padding: const EdgeInsets.all(8),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(12),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.05), blurRadius: 10, offset: const Offset(0, 4)),
        ],
      ),
      child: Stack(
        children: [
          Icon(icon, color: isDark ? Colors.white : const Color(0xFF081B3A), size: 28),
          if (hasBadge)
            Positioned(
              right: 0, top: 0,
              child: Container(
                width: 10, height: 10,
                decoration: BoxDecoration(color: primaryColor, shape: BoxShape.circle, border: Border.all(color: isDark ? const Color(0xFF12151C) : Colors.white, width: 2)),
              ),
            ),
        ],
      ),
    );

    if (isInteractive && onTap != null) {
      return ResponsiveButton(onTap: onTap, child: content);
    }
    return content;
  }

  Widget _buildWelcomeGreeting(bool isDark) {
    final user = FirebaseAuth.instance.currentUser;
    String initialName = user?.displayName?.split(' ').first ?? "User";

    return EntranceFader(
      delay: const Duration(milliseconds: 600),
      duration: const Duration(milliseconds: 1000),
      offset: const Offset(-20, 0),
      child: StreamBuilder<DocumentSnapshot<Map<String, dynamic>>>(
        stream: FirebaseFirestore.instance.collection('users').doc(user?.uid).snapshots(),
        builder: (context, snapshot) {
          String displayName = initialName;

          if (snapshot.hasData && snapshot.data!.exists) {
            final data = snapshot.data!.data();
            displayName = data?['username'] ?? data?['fullName']?.split(' ').first ?? initialName;
          }

          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                "Welcome, ",
                style: TextStyle(
                  fontSize: 22,
                  fontWeight: FontWeight.w300,
                  color: isDark ? Colors.white70 : const Color(0xFF081B3A).withValues(alpha: 0.7),
                ),
              ),
              Text(
                displayName,
                style: TextStyle(
                  fontSize: 26,
                  fontWeight: FontWeight.bold,
                  color: isDark ? Colors.white : const Color(0xFF081B3A),
                  height: 1.1,
                ),
              ),
            ],
          );
        },
      ),
    );
  }

  Widget _buildCentralLogo() {
    return Center(
      child: EntranceFader(
        delay: const Duration(milliseconds: 700),
        duration: const Duration(milliseconds: 1200),
        child: RepaintBoundary(
          child: AnimatedBuilder(
            animation: _logoController,
            builder: (context, child) {
              return Transform.translate(
                offset: Offset(0, 15 * _logoController.value), // Bobbing effect
                child: child,
              );
            },
            child: Hero(
              tag: 'app_logo',
              child: Image.asset(
                'assets/app_icon-remove.png',
                width: 220,
                height: 220,
                fit: BoxFit.contain,
                filterQuality: FilterQuality.low,
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSideDrawer(bool isDark, S s) {
    final primaryColor = isDark ? Colors.white : Theme.of(context).primaryColor;
    return Drawer(
      width: MediaQuery.of(context).size.width * 0.75, // Reduced width
      backgroundColor: isDark ? const Color(0xFF020408) : Colors.white,
      child: RepaintBoundary(
        child: Column(
          children: [
            EntranceFader(
            delay: Duration.zero, // Show immediately as drawer slides
            offset: const Offset(0, -10),
            child: DrawerHeader(
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: isDark
                      ? [const Color(0xFF081B3A), const Color(0xFF020408)]
                      : [const Color(0xFFEEF8F1), const Color(0xFFEAF7FF)],
                ),
              ),
              child: Row(
                children: [
                  Image.asset('assets/app_icon-remove.png', width: 60, height: 60),
                  const SizedBox(width: 15),
                  Expanded(
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          s.appTitle,
                          style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: primaryColor),
                        ),
                        Text(
                          "${s.version} 1.0.0",
                          style: const TextStyle(fontSize: 12, color: Colors.grey),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
          _buildAnimatedDrawerItem(0, Icons.settings_outlined, s.appSettings, isDark, const SettingsPage()),
          _buildAnimatedDrawerItem(1, Icons.help_outline_rounded, s.helpSupport, isDark, GenericInfoPage(
            title: s.helpSupport,
            icon: Icons.help_outline_rounded,
            content: "### APK Scan\n* Select an APK, start the scan, and wait for the analysis result. Scan time may vary depending on file size, network connection, and server processing.\n\n### URL Scan\n* Submit a suspicious URL through the URL analysis feature to check for potential phishing or security risks.\n\n### Login Issues\n* Check your internet connection and login details. If the problem continues, try again later or contact support.\n\n### Upload Issues\n* Make sure the selected file is a valid APK and that the application has the required file-access permission.\n\n### Notifications\n* Check your device settings and make sure CyberRakshak has notification permission enabled.\n\n### AI Chatbot\n* The chatbot provides cybersecurity-related assistance. AI responses may not always be completely accurate, so verify important information from reliable sources.\n\n### Report a Problem\n* When contacting support, provide the problem description, relevant error message, and the steps that caused the issue. Never share passwords or authentication codes.\n\n### Contact Support\n* For any questions, issues, or feedback, contact us at:\n**cyberrakshak.support@gmail.com**",
          )),
          _buildAnimatedDrawerItem(2, Icons.description_outlined, s.termsConditions, isDark, GenericInfoPage(
            title: s.termsConditions,
            icon: Icons.description_outlined,
            content: "### Terms and Conditions\nBy using CyberRakshak, you agree to these Terms and Conditions.\n\n### Acceptable Use\n* CyberRakshak must be used only for lawful and legitimate cybersecurity purposes.\n* Users must not use the application for unauthorized access, attacks, harmful activities, or illegal content.\n\n### User Responsibility\n* Users are responsible for the APK files, URLs, and other content they submit.\n* Do not upload confidential or sensitive information unnecessarily.\n\n### Analysis Results\n* CyberRakshak uses automated analysis and machine learning techniques.\n* Detection results may not always be accurate, so they should be treated as security indicators rather than absolute guarantees.\n\n### Service Availability\n* The application may occasionally be unavailable due to maintenance, technical problems, network issues, or third-party services.\n\n### Liability\n* CyberRakshak is a security assistance tool. Users should not rely solely on its results for important security decisions.\n\n* These terms may be updated when the application or its services change.",
          )),
          _buildAnimatedDrawerItem(3, Icons.privacy_tip_outlined, s.privacyPolicy, isDark, GenericInfoPage(
            title: s.privacyPolicy,
            icon: Icons.privacy_tip_outlined,
            content: "### Privacy Policy\nCyberRakshak respects user privacy and handles information responsibly.\n\n### Information We May Process\n* Account information used for login/authentication.\n* APK files and URLs submitted for analysis.\n* Scan results and scan history.\n* Technical information required for app functionality.\n\n### How We Use Information\n* The information may be used to perform security analysis, provide scan results, maintain scan history, improve application performance, and provide chatbot/AI assistance.\n* CyberRakshak may use Firebase and other third-party services for authentication, storage, notifications, and application functionality.\n\n### User Safety\n* Users should avoid uploading unnecessary personal or sensitive information.\n* We take reasonable measures to protect user information, but no online system can guarantee complete security.\n\n* This Privacy Policy may be updated when application features or data practices change.",
          )),
          _buildAnimatedDrawerItem(4, Icons.feedback_outlined, s.feedback, isDark, const FeedbackPage()),
          _buildAnimatedDrawerItem(5, Icons.info_outline_rounded, s.aboutUs, isDark, GenericInfoPage(
            title: s.aboutUs,
            icon: Icons.info_outline_rounded,
            content: "### About Us\n* CyberRakshak is a cybersecurity application designed to help users detect potentially malicious Android applications and suspicious or phishing URLs.\n* The application uses static analysis, dynamic analysis, machine learning models, and security detection techniques to analyze APK files and links and provide understandable security results.\n\n### Our Goal\n* Our goal is to improve cybersecurity awareness and help users make safer decisions before installing unknown applications or opening suspicious links.\n* CyberRakshak is developed as a cybersecurity project and its results should be considered as security assistance, not an absolute guarantee of safety.",
          )),
          const Divider(),
          _buildAnimatedDrawerItem(6, Icons.logout_rounded, s.logOut, isDark, const AuthScreen(), isLogout: true),
          _buildConnectWithUs(isDark, s),
          const Spacer(),
          const Padding(
            padding: EdgeInsets.all(20.0),
            child: EntranceFader(
              delay: Duration(milliseconds: 800),
              child: Text(
                "Made with ❤️ for a Secure India",
                style: TextStyle(color: Colors.grey, fontSize: 10),
              ),
            ),
          ),
        ],
      ),
    ),
    );
  }

  void _launchURL(String url) async {
    final Uri uri = Uri.parse(url);
    if (!await launchUrl(uri, mode: LaunchMode.externalApplication)) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not launch $url')),
        );
      }
    }
  }

  void _showInstagramOptions() {
    final ids = ['niranjan_bachhav', 'patilnageshwar_45', 'lakhan_khairnar_007'];
    showModalBottomSheet(
      context: context,
      backgroundColor: Colors.transparent,
      builder: (context) {
        final isDark = Theme.of(context).brightness == Brightness.dark;
        return Container(
          padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 16),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 40,
                height: 4,
                decoration: BoxDecoration(
                  color: Colors.grey.withValues(alpha: 0.3),
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
              const SizedBox(height: 20),
              const Text("Instagram", style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
              const SizedBox(height: 15),
              ...ids.map((id) => ListTile(
                leading: Container(
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: const Color(0xFFE1306C).withValues(alpha: 0.1),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Icon(Icons.alternate_email, color: Color(0xFFE1306C), size: 20),
                ),
                title: Text(id, style: const TextStyle(fontWeight: FontWeight.w500)),
                trailing: const Icon(Icons.open_in_new_rounded, size: 16, color: Colors.grey),
                onTap: () {
                  Navigator.pop(context);
                  _launchURL('https://www.instagram.com/$id/');
                },
              )),
              const SizedBox(height: 10),
            ],
          ),
        );
      },
    );
  }

  void _showGoogleOptions() {
    final emails = [
      'niranjanbachhav25@gmail.com',
      'patilnageshwar45@gmail.com',
      'laxmankhairnar168@gmail.com',
      'meghadeore371@gmail.com'
    ];
    showModalBottomSheet(
      context: context,
      backgroundColor: Colors.transparent,
      builder: (context) {
        final isDark = Theme.of(context).brightness == Brightness.dark;
        return Container(
          padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 16),
          decoration: BoxDecoration(
            color: isDark ? const Color(0xFF12151C) : Colors.white,
            borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 40,
                height: 4,
                decoration: BoxDecoration(
                  color: Colors.grey.withValues(alpha: 0.3),
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
              const SizedBox(height: 20),
              const Text("Google (Email)", style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
              const SizedBox(height: 15),
              ...emails.map((email) => ListTile(
                leading: Container(
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: const Color(0xFF4285F4).withValues(alpha: 0.1),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Icon(Icons.email_outlined, color: Color(0xFF4285F4), size: 20),
                ),
                title: Text(email, style: const TextStyle(fontWeight: FontWeight.w500)),
                trailing: const Icon(Icons.open_in_new_rounded, size: 16, color: Colors.grey),
                onTap: () {
                  Navigator.pop(context);
                  _launchURL('mailto:$email');
                },
              )),
              const SizedBox(height: 10),
            ],
          ),
        );
      },
    );
  }

  Widget _buildConnectWithUs(bool isDark, S s) {
    return Padding(
      padding: const EdgeInsets.only(left: 24, right: 24, top: 10, bottom: 25),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            s.connectWithUs,
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: isDark ? Colors.white : const Color(0xFF081B3A),
            ),
          ),
          const SizedBox(height: 15),
          Row(
            mainAxisAlignment: MainAxisAlignment.start,
            children: [
              _buildSocialIcon(
                imageUrl: 'https://cdn-icons-png.flaticon.com/512/174/174855.png',
                onTap: _showInstagramOptions,
              ),
              const SizedBox(width: 20),
              _buildSocialIcon(
                imageUrl: 'https://cdn-icons-png.flaticon.com/512/2991/2991148.png',
                onTap: _showGoogleOptions,
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSocialIcon({required String imageUrl, required VoidCallback onTap}) {
    return ResponsiveButton(
      onTap: onTap,
      child: Container(
        width: 60,
        height: 60,
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: Colors.white,
          borderRadius: BorderRadius.circular(15),
          boxShadow: [
            BoxShadow(
              color: Colors.black.withOpacity(0.08),
              blurRadius: 15,
              offset: const Offset(0, 5),
            ),
          ],
        ),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(8),
          child: Image.network(
            imageUrl,
            fit: BoxFit.contain,
            loadingBuilder: (context, child, loadingProgress) {
              if (loadingProgress == null) return child;
              return Center(
                child: SizedBox(
                  width: 20,
                  height: 20,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    value: loadingProgress.expectedTotalBytes != null
                        ? loadingProgress.cumulativeBytesLoaded / loadingProgress.expectedTotalBytes!
                        : null,
                  ),
                ),
              );
            },
            errorBuilder: (context, error, stackTrace) => const Icon(Icons.broken_image_outlined, size: 24, color: Colors.grey),
          ),
        ),
      ),
    );
  }

  Widget _buildAnimatedDrawerItem(int index, IconData icon, String title, bool isDark, Widget targetPage, {bool isLogout = false}) {
    return EntranceFader(
      delay: Duration(milliseconds: 50 + (index * 50)), // Snappier stagger
      duration: const Duration(milliseconds: 600),      // Professional speed
      offset: const Offset(-30, 0),                     // Side slide
      scale: 0.95,                                      // Very subtle expansion
      curve: Curves.easeOutCubic,
      child: _buildDrawerItem(icon, title, isDark, targetPage, isLogout: isLogout),
    );
  }

  Widget _buildDrawerItem(IconData icon, String title, bool isDark, Widget targetPage, {bool isLogout = false}) {
    final primaryColor = isDark ? Colors.white : Theme.of(context).primaryColor;
    return ListTile(
      leading: Icon(icon, color: isLogout ? Colors.redAccent : primaryColor),
      title: Text(
        title,
        style: TextStyle(
          color: isLogout ? Colors.redAccent : (isDark ? Colors.white : const Color(0xFF081B3A)),
          fontWeight: FontWeight.w500,
        ),
      ),
      onTap: () async {
        Navigator.pop(context);
        if (isLogout) {
          await FirebaseAuth.instance.signOut();
          await GoogleSignIn().signOut();
          if (mounted) {
            Navigator.pushAndRemoveUntil(context, AppUtils.animatedRoute(targetPage), (route) => false);
          }
        } else {
          _navigateToPage(targetPage);
        }
      },
    );
  }

  Widget _buildQuickAccessSection(bool isDark, S s) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(s.quickAccess, style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
        const SizedBox(height: 15),
        GridView.count(
          crossAxisCount: 2,
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          mainAxisSpacing: 15,
          crossAxisSpacing: 15,
          childAspectRatio: 0.85, // Adjust based on content height
          children: [
            _buildQuickAccessCard(
              isDark,
              icon: Icons.upload_file_rounded,
              title: s.qaUploadTitle,
              desc: s.qaUploadDesc,
              btnText: s.qaUploadBtn,
              color: const Color(0xFF4CAF50),
              onTap: () => _navigateToPage(const ScanPage()),
            ),
            _buildQuickAccessCard(
              isDark,
              icon: Icons.biotech_rounded,
              title: s.qaLabTitle,
              desc: s.qaLabDesc,
              btnText: s.qaLabBtn,
              color: const Color(0xFF3FA9F5),
              onTap: () => setState(() => _selectedIndex = 1),
            ),
            _buildQuickAccessCard(
              isDark,
              icon: Icons.link_rounded,
              title: s.qaPhishTitle,
              desc: s.qaPhishDesc,
              btnText: s.qaPhishBtn,
              color: const Color(0xFFFF9800),
              onTap: () => _navigateToPage(const PhishingPage()),
            ),
            _buildQuickAccessCard(
              isDark,
              icon: Icons.history_rounded,
              title: s.qaHistoryTitle,
              desc: s.qaHistoryDesc,
              btnText: s.qaHistoryBtn,
              color: const Color(0xFF607D8B),
              onTap: () => _navigateToPage(const HistoryPage(showBackButton: true)),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildQuickAccessCard(bool isDark, {required IconData icon, required String title, required String desc, required String btnText, required Color color, required VoidCallback onTap}) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 10, offset: const Offset(0, 4)),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: color.withValues(alpha: 0.1), borderRadius: BorderRadius.circular(12)),
            child: Icon(icon, color: color, size: 24),
          ),
          const SizedBox(height: 12),
          Text(
            title,
            style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A)),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
          const SizedBox(height: 4),
          Expanded(
            child: Text(
              desc,
              style: TextStyle(fontSize: 10, color: Colors.grey[600], height: 1.2),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
          ),
          const SizedBox(height: 10),
          ResponsiveButton(
            onTap: onTap,
            child: Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(vertical: 8),
              decoration: BoxDecoration(
                color: color,
                borderRadius: BorderRadius.circular(10),
                boxShadow: [BoxShadow(color: color.withValues(alpha: 0.2), blurRadius: 8, offset: const Offset(0, 4))],
              ),
              child: Center(
                child: Text(
                  btnText.toUpperCase(),
                  style: const TextStyle(color: Colors.white, fontSize: 10, fontWeight: FontWeight.bold, letterSpacing: 0.5)
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSectionHeader(String title, String action, bool isDark) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(title, style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: isDark ? Colors.white : const Color(0xFF081B3A))),
        TextButton(
          onPressed: () => _navigateToPage(const HistoryPage(showBackButton: true)),
          child: Text(
            action,
            style: TextStyle(
              color: isDark ? Colors.white : Theme.of(context).primaryColor,
              fontWeight: FontWeight.bold,
              fontSize: 15,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildOverviewGrid(bool isDark, S s) {
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      physics: const BouncingScrollPhysics(),
      child: Row(
        children: [
          SizedBox(
            width: 140,
            child: ResponsiveButton(
              onTap: () async {
                await Navigator.push(context, AppUtils.animatedRoute(const HistoryPage(showBackButton: true)));
                _loadScanStats(); // Refresh stats when returning from history
              },
              child: _buildMetricCard(s.totalScans, _formatNumber(_totalScans), Icons.search_rounded, const Color(0xFF3FA9F5), true, isDark)
            ),
          ),
          const SizedBox(width: 12),
          SizedBox(
            width: 140,
            child: _buildMetricCard(s.threatsFound, _formatNumber(_threatsFound), Icons.error_outline_rounded, const Color(0xFFFF5252), true, isDark),
          ),
          const SizedBox(width: 12),
          SizedBox(
            width: 140,
            child: _buildMetricCard(s.safeApps, _formatNumber(_safeApps), Icons.check_circle_outline_rounded, const Color(0xFF4CAF50), true, isDark),
          ),
        ],
      ),
    );
  }

  String _formatNumber(int n) {
    if (n >= 1000) {
      return '${(n / 1000).toStringAsFixed(1)}K';
    }
    return n.toString();
  }

  Widget _buildMetricCard(String title, String value, IconData icon, Color accentColor, bool useGradient, bool isDark) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: BorderRadius.circular(24),
        gradient: useGradient
            ? LinearGradient(
          colors: [
            accentColor,
            accentColor.withValues(alpha: 0.8),
          ],
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
        )
            : null,
        boxShadow: [
          BoxShadow(color: accentColor.withValues(alpha: 0.15), blurRadius: 15, offset: const Offset(0, 8)),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: Colors.white.withValues(alpha: 0.2),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: Colors.white, size: 20),
          ),
          const SizedBox(height: 12),
          Text(
            title,
            style: const TextStyle(
              fontSize: 10,
              color: Colors.white70,
              fontWeight: FontWeight.w600,
            ),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
          const SizedBox(height: 2),
          Text(
            value,
            style: const TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.bold,
              color: Colors.white,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBottomNav(bool isDark, S s) {
    return Container(
      decoration: BoxDecoration(
        color: isDark ? const Color(0xFF12151C) : Colors.white,
        borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
        boxShadow: [
          BoxShadow(color: Colors.black.withValues(alpha: 0.06), blurRadius: 20, offset: const Offset(0, -5)),
        ],
      ),
      child: ClipRRect(
        borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
        child: BottomAppBar(
          color: isDark ? const Color(0xFF12151C) : Colors.white,
          elevation: 0,
          shape: const CircularNotchedRectangle(),
          notchMargin: 10,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                _buildNavItem(0, Icons.home_rounded, s.home, isDark),
                _buildNavItem(1, Icons.biotech_rounded, s.cyberLab, isDark),
                const SizedBox(width: 40),
                _buildNavItem(2, Icons.link_rounded, s.linkScan, isDark),
                _buildNavItem(3, Icons.person_rounded, s.profile, isDark),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildNavItem(int index, IconData icon, String label, bool isDark) {
    final primaryColor = isDark ? Colors.white : Theme.of(context).primaryColor;
    bool isSelected = _selectedIndex == index;
    return GestureDetector(
      onTap: () {
        if (index == 3) {
          _navigateToPage(const ProfileScreen());
        } else if (index == 2) {
          _navigateToPage(const PhishingPage());
        } else if (index == 1) {
          setState(() => _selectedIndex = index);
        } else {
          setState(() => _selectedIndex = index);
        }
      },
      behavior: HitTestBehavior.opaque,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          index == 3
              ? Hero(
            tag: 'profile_pic',
            child: Icon(icon, color: isSelected ? primaryColor : (isDark ? Colors.white54 : const Color(0xFF757575)), size: 26),
          )
              : Icon(icon, color: isSelected ? primaryColor : (isDark ? Colors.white54 : const Color(0xFF757575)), size: 26),
          const SizedBox(height: 4),
          Text(label, style: TextStyle(color: isSelected ? primaryColor : (isDark ? Colors.white54 : const Color(0xFF757575)), fontSize: 11, fontWeight: isSelected ? FontWeight.bold : FontWeight.w500)),
        ],
      ),
    );
  }

  Widget _buildCentralScanButton() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primaryColor = isDark ? Colors.white : Theme.of(context).primaryColor;
    final iconColor = isDark ? Colors.black : Colors.white;

    return Transform.translate(
      offset: const Offset(0, 25), // Lowered more
      child: ResponsiveButton(
        onTap: () => _navigateToPage(const ScanPage()),
        child: Container(
          width: 68, height: 68,
          decoration: BoxDecoration(
            color: primaryColor, shape: BoxShape.circle,
            boxShadow: [BoxShadow(color: primaryColor.withValues(alpha: 0.3), blurRadius: 15, offset: const Offset(0, 6))],
            gradient: LinearGradient(
              colors: isDark
                  ? [Colors.white, Colors.white.withValues(alpha: 0.8)]
                  : [primaryColor, primaryColor.withValues(alpha: 0.8)],
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
            ),
          ),
          child: Icon(Icons.security_rounded, color: iconColor, size: 34),
        ),
      ),
    );
  }
}

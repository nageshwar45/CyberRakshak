import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:firebase_core/firebase_core.dart';
import 'firebase_options.dart';
import 'splash_screen.dart';
import 'localization.dart';
import 'background_service.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await Firebase.initializeApp(
    options: DefaultFirebaseOptions.currentPlatform,
  );
  
  // Initialize Background Service (Workmanager)
  await BackgroundService.init();

  // Initialize Local Notifications
  final flutterLocalNotificationsPlugin = FlutterLocalNotificationsPlugin();
  const initializationSettingsAndroid = AndroidInitializationSettings('@mipmap/ic_launcher');
  const initializationSettings = InitializationSettings(android: initializationSettingsAndroid);
  await flutterLocalNotificationsPlugin.initialize(initializationSettings);

  final prefs = await SharedPreferences.getInstance();
  
  // Set system UI style for transparency
  SystemChrome.setSystemUIOverlayStyle(const SystemUiOverlayStyle(
    statusBarColor: Colors.transparent,
    statusBarIconBrightness: Brightness.dark,
    statusBarBrightness: Brightness.light,
    systemNavigationBarColor: Colors.transparent,
    systemNavigationBarIconBrightness: Brightness.dark,
  ));

  // Load saved theme
  themeIndexNotifier.value = prefs.getInt('app_theme_index') ?? 0;
  
  // Load saved language
  String? savedLang = prefs.getString('app_language_code');
  if (savedLang != null) {
    localeNotifier.value = Locale(savedLang);
  }

  // Check if we should skip splash (last active < 2 mins ago)
  final int lastActive = prefs.getInt('last_active_timestamp') ?? 0;
  final int now = DateTime.now().millisecondsSinceEpoch;
  if (now - lastActive < 120000) { // 2 minutes
    shouldSkipSplashNotifier.value = true;
  }

  runApp(const MyApp());
}

// Global notifiers for state management
final ValueNotifier<int> themeIndexNotifier = ValueNotifier(0);
final ValueNotifier<Locale> localeNotifier = ValueNotifier(const Locale('en'));
final ValueNotifier<bool> shouldSkipSplashNotifier = ValueNotifier(false);

class MyApp extends StatefulWidget {
  const MyApp({super.key});

  @override
  State<MyApp> createState() => _MyAppState();
}

class _MyAppState extends State<MyApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused || state == AppLifecycleState.inactive) {
      // Save current timestamp when leaving the app
      SharedPreferences.getInstance().then((prefs) {
        prefs.setInt('last_active_timestamp', DateTime.now().millisecondsSinceEpoch);
      });
    }
  }

  static List<ThemeData> themes = [
    _buildTheme(const Color(0xFF4CAF50), const Color(0xFFF8FAFF)), // 0: Cyber Green
    _buildTheme(const Color(0xFF1976D2), const Color(0xFFF8FAFF)), // 1: Ocean Blue
    _buildTheme(const Color(0xFFFF9800), const Color(0xFFF8FAFF)), // 2: Sunset Orange
    _buildTheme(const Color(0xFF673AB7), const Color(0xFFF8FAFF)), // 3: Royal Purple
    _buildTheme(const Color(0xFF009688), const Color(0xFFF8FAFF)), // 4: Deep Teal
    _buildTheme(const Color(0xFFE91E63), const Color(0xFFF8FAFF)), // 5: Passion Pink
    _buildTheme(const Color(0xFF607D8B), const Color(0xFFF8FAFF)), // 6: Steel Grey
    _buildTheme(const Color(0xFF795548), const Color(0xFFF8FAFF)), // 7: Earth Brown
    _buildTheme(const Color(0xFF9C27B0), const Color(0xFFF8FAFF)), // 8: Vivid Violet
    _buildTheme(const Color(0xFF3F51B5), const Color(0xFFF8FAFF)), // 9: Indigo Night
    _buildTheme(const Color(0xFFFFC107), const Color(0xFFF8FAFF)), // 10: Amber Gold
    _buildTheme(const Color(0xFF00BCD4), const Color(0xFFF8FAFF)), // 11: Sky Cyan
  ];

  static ThemeData _buildTheme(Color primaryColor, Color scaffoldBg) {
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: ColorScheme.fromSeed(
        seedColor: primaryColor,
        primary: primaryColor,
        surface: Colors.white,
      ),
      scaffoldBackgroundColor: scaffoldBg,
      fontFamily: 'Roboto',
      appBarTheme: const AppBarTheme(
        systemOverlayStyle: SystemUiOverlayStyle.dark,
      ),
      cardTheme: const CardThemeData(
        color: Colors.white,
        surfaceTintColor: Colors.white,
        elevation: 2,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.all(Radius.circular(24))),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<int>(
      valueListenable: themeIndexNotifier,
      builder: (_, int currentThemeIndex, child) {
        return ValueListenableBuilder<Locale>(
          valueListenable: localeNotifier,
          builder: (_, Locale currentLocale, child) {
            return MaterialApp(
              title: 'CyberRakshak',
              debugShowCheckedModeBanner: false,
              theme: themes[currentThemeIndex % themes.length],
              themeMode: ThemeMode.light, // Force Light Mode as requested
              locale: currentLocale,
              localizationsDelegates: [
                const AppLocalizationsDelegate(),
                GlobalMaterialLocalizations.delegate,
                GlobalWidgetsLocalizations.delegate,
                GlobalCupertinoLocalizations.delegate,
              ],
              supportedLocales: const [
                Locale('en'), Locale('mr'), Locale('hi'),
                Locale('gu'), Locale('te'),
              ],
              home: const SplashScreen(),
            );
          },
        );
      },
    );
  }
}

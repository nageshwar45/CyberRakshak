import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'main.dart';
import 'localization.dart';
import 'animated_button.dart';
import 'utils.dart';

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  bool _notificationsEnabled = true;

  @override
  void initState() {
    super.initState();
    _loadNotificationSetting();
  }

  Future<void> _loadNotificationSetting() async {
    final prefs = await SharedPreferences.getInstance();
    if (mounted) {
      setState(() {
        _notificationsEnabled = prefs.getBool('notifications_enabled') ?? true;
      });
    }
  }

  Future<void> _toggleNotificationSetting(bool value) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool('notifications_enabled', value);
    if (mounted) {
      setState(() {
        _notificationsEnabled = value;
      });
    }
  }
  final Map<String, Locale> _languages = {
    'English (Default)': const Locale('en'),
    'मराठी (Marathi)': const Locale('mr'),
    'हिन्दी (Hindi)': const Locale('hi'),
    'ગુજરાતી (Gujarati)': const Locale('gu'),
    'తెలుగు (Telugu)': const Locale('te'),
  };

  final List<Map<String, dynamic>> _appThemes = [
    {'name': 'Cyber Green', 'color': const Color(0xFF4CAF50)},
    {'name': 'Ocean Blue', 'color': const Color(0xFF1976D2)},
    {'name': 'Sunset Orange', 'color': const Color(0xFFFF9800)},
    {'name': 'Royal Purple', 'color': const Color(0xFF673AB7)},
    {'name': 'Deep Teal', 'color': const Color(0xFF009688)},
    {'name': 'Passion Pink', 'color': const Color(0xFFE91E63)},
    {'name': 'Steel Grey', 'color': const Color(0xFF607D8B)},
    {'name': 'Earth Brown', 'color': const Color(0xFF795548)},
    {'name': 'Vivid Violet', 'color': const Color(0xFF9C27B0)},
    {'name': 'Indigo Night', 'color': const Color(0xFF3F51B5)},
    {'name': 'Amber Gold', 'color': const Color(0xFFFFC107)},
    {'name': 'Sky Cyan', 'color': const Color(0xFF00BCD4)},
  ];

  String _getLanguageName(Locale locale) {
    return _languages.entries
        .firstWhere((e) => e.value.languageCode == locale.languageCode, 
                    orElse: () => _languages.entries.first)
        .key;
  }

  void _showLanguageDialog(S s) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(s.selectLanguage),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
        content: SizedBox(
          width: double.maxFinite,
          child: ListView.builder(
            shrinkWrap: true,
            itemCount: _languages.length,
            itemBuilder: (context, index) {
              String name = _languages.keys.elementAt(index);
              Locale loc = _languages.values.elementAt(index);
              return ListTile(
                title: Text(name, style: TextStyle(
                  fontWeight: localeNotifier.value.languageCode == loc.languageCode ? FontWeight.bold : FontWeight.normal,
                  color: localeNotifier.value.languageCode == loc.languageCode ? Theme.of(context).primaryColor : null,
                )),
                onTap: () async {
                  final prefs = await SharedPreferences.getInstance();
                  await prefs.setString('app_language_code', loc.languageCode);
                  localeNotifier.value = loc;
                  if (context.mounted) Navigator.pop(context);
                },
              );
            },
          ),
        ),
      ),
    );
  }

  Future<void> _showThemeDialog(S s) async {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(s.activeGuard),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
        content: SizedBox(
          width: double.maxFinite,
          child: ListView.builder(
            shrinkWrap: true,
            itemCount: _appThemes.length,
            itemBuilder: (context, index) {
              final bool isSelected = themeIndexNotifier.value == index;
              return ListTile(
                leading: CircleAvatar(backgroundColor: _appThemes[index]['color'], radius: 14),
                title: Text(_appThemes[index]['name'], style: TextStyle(
                  fontWeight: isSelected ? FontWeight.bold : FontWeight.normal,
                  color: isSelected ? _appThemes[index]['color'] : null,
                )),
                trailing: isSelected ? Icon(Icons.check_circle_rounded, color: _appThemes[index]['color']) : null,
                onTap: () async {
                  final prefs = await SharedPreferences.getInstance();
                  await prefs.setInt('app_theme_index', index);
                  themeIndexNotifier.value = index;
                  if (context.mounted) Navigator.pop(context);
                },
              );
            },
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final s = S.of(context);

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
                color: Colors.white.withValues(alpha: 0.8),
                borderRadius: BorderRadius.circular(12),
              ),
              child: const Icon(Icons.arrow_back_ios_new_rounded, color: Color(0xFF081B3A), size: 20),
            ),
          ),
        ),
        title: Text(
          s.appSettings,
          style: const TextStyle(color: Color(0xFF081B3A), fontWeight: FontWeight.bold),
        ),
        centerTitle: true,
        systemOverlayStyle: const SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: Brightness.dark,
        ),
      ),
      body: Stack(
        children: [
          Positioned.fill(
            child: AppUtils.buildBackground(context),
          ),
          SafeArea(
            child: ListView(
              padding: const EdgeInsets.all(24),
              children: [
                _buildSettingsSection(s.general, [
                  _buildSettingTile(Icons.language_rounded, s.language, _getLanguageName(localeNotifier.value), onTap: () => _showLanguageDialog(s)),
                  _buildSwitchTile(Icons.notifications_active_outlined, s.notifications, _notificationsEnabled, _toggleNotificationSetting),
                ]),
                const SizedBox(height: 30),
                _buildSettingsSection(s.settingsSecurity, [
                  _buildSettingTile(
                    Icons.palette_rounded, 
                    s.activeGuard, 
                    _appThemes[themeIndexNotifier.value]['name'], 
                    onTap: () => _showThemeDialog(s)
                  ),
                ]),
                const SizedBox(height: 30),
                _buildSettingsSection(s.maintenance, [
                  _buildSettingTile(Icons.verified_user_outlined, s.version, "1.0.0"),
                  _buildSettingTile(Icons.update_rounded, s.checkUpdates, "Latest"),
                ]),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSettingsSection(String title, List<Widget> items) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(left: 10, bottom: 12),
          child: Text(
            title,
            style: TextStyle(fontSize: 14, fontWeight: FontWeight.bold, color: const Color(0xFF081B3A).withValues(alpha: 0.6)),
          ),
        ),
        Container(
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: BorderRadius.circular(24),
            boxShadow: [BoxShadow(color: Colors.black.withValues(alpha: 0.04), blurRadius: 10, offset: const Offset(0, 4))],
          ),
          child: Column(children: items),
        ),
      ],
    );
  }

  Widget _buildSettingTile(IconData icon, String title, String value, {VoidCallback? onTap}) {
    return ResponsiveButton(
      onTap: onTap ?? () {},
      child: ListTile(
        leading: Icon(icon, color: Theme.of(context).primaryColor, size: 22),
        title: Text(title, style: const TextStyle(color: Color(0xFF081B3A), fontWeight: FontWeight.w600, fontSize: 15)),
        subtitle: Text(value, style: const TextStyle(color: Colors.grey, fontSize: 12)),
        trailing: const Icon(Icons.chevron_right_rounded, color: Colors.grey, size: 20),
      ),
    );
  }

  Widget _buildSwitchTile(IconData icon, String title, bool value, ValueChanged<bool> onChanged) {
    return SwitchListTile(
      secondary: Icon(icon, color: Theme.of(context).primaryColor, size: 22),
      title: Text(title, style: TextStyle(color: const Color(0xFF081B3A), fontWeight: FontWeight.w600, fontSize: 15)),
      value: value,
      onChanged: onChanged,
      activeThumbColor: Theme.of(context).primaryColor,
    );
  }
}

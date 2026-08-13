import 'package:http/http.dart' as http;
import 'package:webfeed_plus/webfeed_plus.dart';

class CyberAdvisory {
  final String title;
  final String description;
  final String link;
  final String date;
  final DateTime timestamp;
  final String guid;
  final String source;

  CyberAdvisory({
    required this.title,
    required this.description,
    required this.link,
    required this.date,
    required this.timestamp,
    required this.guid,
    required this.source,
  });
}

class CyberFeedService {
  static const Map<String, String> feedSources = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "YCombinator Hacker News": "https://news.ycombinator.com/rss",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "CERT-In Advisories (Govt)": "https://www.cert-in.org.in/rss/advisory.xml",
    "CERT-In Vulnerabilities (Govt)": "https://www.cert-in.org.in/rss/vulnerability.xml",
    "CISA Alerts (US Govt)": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "NCSC Advisories (UK Govt)": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "ACSC Alerts (Aus Govt)": "https://www.cyber.gov.au/acsc/view-all-content/rss",
  };

  Future<List<CyberAdvisory>> fetchAdvisories() async {
    final headers = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
      'Accept': 'application/xml, text/xml, */*',
    };

    List<CyberAdvisory> allAdvisories = [];

    await Future.wait(feedSources.entries.map((entry) async {
      final sourceName = entry.key;
      final url = entry.value;
      try {
        final response = await http.get(Uri.parse(url), headers: headers).timeout(const Duration(seconds: 12));
        if (response.statusCode == 200) {
          try {
            final feed = RssFeed.parse(response.body);
            final items = feed.items?.map((item) {
              DateTime ts = _parseDate(item.pubDate);
              return CyberAdvisory(
                title: item.title ?? "Cybersecurity News",
                description: _stripHtml(item.description ?? "Latest update from $sourceName."),
                link: item.link ?? url,
                date: item.pubDate?.toString() ?? "Recently",
                timestamp: ts,
                guid: item.guid ?? item.link ?? item.title ?? "",
                source: sourceName,
              );
            }).toList() ?? [];
            allAdvisories.addAll(items);
          } catch (e) {
            try {
              final atomFeed = AtomFeed.parse(response.body);
              final items = atomFeed.items?.map((item) {
                DateTime ts = _parseDate(item.updated ?? item.published);
                return CyberAdvisory(
                  title: item.title ?? "Cybersecurity News",
                  description: _stripHtml(item.summary ?? item.content ?? "Latest update from $sourceName."),
                  link: (item.links != null && item.links!.isNotEmpty) ? (item.links!.first.href ?? url) : url,
                  date: (item.updated ?? item.published)?.toString() ?? "Recently",
                  timestamp: ts,
                  guid: item.id ?? item.title ?? "",
                  source: sourceName,
                );
              }).toList() ?? [];
              allAdvisories.addAll(items);
            } catch (e2) {
              print("Failed to parse $sourceName as RSS or Atom: $e2");
            }
          }
        }
      } catch (e) {
        print("Error fetching $sourceName: $e");
      }
    }));

    if (allAdvisories.isEmpty) {
      return _getFallbackAdvisories();
    }

    final oneWeekAgo = DateTime.now().subtract(const Duration(days: 7));
    allAdvisories = allAdvisories.where((advisory) => advisory.timestamp.isAfter(oneWeekAgo)).toList();

    allAdvisories.sort((a, b) => b.timestamp.compareTo(a.timestamp));
    return allAdvisories;
  }

  DateTime _parseDate(dynamic dateObj) {
    if (dateObj == null) return DateTime.now();
    if (dateObj is DateTime) return dateObj;
    if (dateObj is String) {
      try {
        return DateTime.parse(dateObj);
      } catch (_) {
        // Simple fallback
        return DateTime.now();
      }
    }
    return DateTime.now();
  }

  String _stripHtml(String htmlString) {
    RegExp exp = RegExp(r"<[^>]*>", multiLine: true, caseSensitive: true);
    return htmlString.replaceAll(exp, '').trim();
  }

  List<CyberAdvisory> _getFallbackAdvisories() {
    return [
      CyberAdvisory(
        title: "Latest Cybersecurity Update",
        description: "Check the latest threats, vulnerabilities, and data breaches online.",
        link: "https://thehackernews.com",
        date: "Today",
        timestamp: DateTime.now(),
        guid: "fall-1",
        source: "The Hacker News",
      ),
      CyberAdvisory(
        title: "Security Best Practices",
        description: "Enable Two-Factor Authentication and avoid clicking suspicious links.",
        link: "https://www.bleepingcomputer.com/",
        date: "Yesterday",
        timestamp: DateTime.now().subtract(const Duration(days: 1)),
        guid: "fall-2",
        source: "BleepingComputer",
      ),
    ];
  }
}

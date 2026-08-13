import 'package:http/http.dart' as http;
import 'package:webfeed_plus/webfeed_plus.dart';

class CyberAdvisory {
  final String title;
  final String description;
  final String link;
  final String date;
  final String guid;

  CyberAdvisory({
    required this.title,
    required this.description,
    required this.link,
    required this.date,
    required this.guid,
  });
}

class CyberFeedService {
  // Official The Hacker News RSS Feed
  static const String advisoryUrl = "https://feeds.feedburner.com/TheHackersNews";
  static const String vulnerabilityUrl = "https://feeds.feedburner.com/TheHackersNews"; // Same feed as fallback

  Future<List<CyberAdvisory>> fetchAdvisories() async {
    try {
      // Use standard browser User-Agent to avoid being blocked by govt firewalls
      final headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
        'Accept': 'application/xml, text/xml, */*',
      };

      final response = await http.get(Uri.parse(advisoryUrl), headers: headers)
          .timeout(const Duration(seconds: 10));

      if (response.statusCode == 200) {
        final feed = RssFeed.parse(response.body);
        final list = feed.items?.map((item) {
          return CyberAdvisory(
            title: item.title ?? "Cybersecurity News",
            description: _stripHtml(item.description ?? "Latest cybersecurity update from The Hacker News."),
            link: item.link ?? "https://thehackernews.com",
            date: item.pubDate?.toString() ?? DateTime.now().toString(),
            guid: item.guid ?? item.link ?? item.title ?? "",
          );
        }).toList() ?? [];
        
        if (list.isEmpty) return _getFallbackAdvisories();
        return list;
      } else {
        // Try fallback to vulnerabilities if advisories fail
        return await _fetchVulnerabilities(headers);
      }
    } catch (e) {
      print("Error fetching Hacker News feed: $e");
      return _getFallbackAdvisories();
    }
  }

  Future<List<CyberAdvisory>> _fetchVulnerabilities(Map<String, String> headers) async {
    try {
      final response = await http.get(Uri.parse(vulnerabilityUrl), headers: headers)
          .timeout(const Duration(seconds: 8));
      if (response.statusCode == 200) {
        final feed = RssFeed.parse(response.body);
        return feed.items?.map((item) {
          return CyberAdvisory(
            title: item.title ?? "Cybersecurity News",
            description: _stripHtml(item.description ?? "Latest cybersecurity update from The Hacker News."),
            link: item.link ?? "https://thehackernews.com",
            date: item.pubDate?.toString() ?? DateTime.now().toString(),
            guid: item.guid ?? item.link ?? item.title ?? "",
          );
        }).toList() ?? _getFallbackAdvisories();
      }
    } catch (_) {}
    return _getFallbackAdvisories();
  }

  String _stripHtml(String htmlString) {
    RegExp exp = RegExp(r"<[^>]*>", multiLine: true, caseSensitive: true);
    return htmlString.replaceAll(exp, '').trim();
  }

  List<CyberAdvisory> _getFallbackAdvisories() {
    return [
      CyberAdvisory(
        title: "Latest Cybersecurity Update",
        description: "Check the latest threats, vulnerabilities, and data breaches on The Hacker News.",
        link: "https://thehackernews.com",
        date: "Today",
        guid: "fall-1",
      ),
      CyberAdvisory(
        title: "Security Best Practices",
        description: "Enable Two-Factor Authentication and avoid clicking suspicious links.",
        link: "https://thehackernews.com",
        date: "Yesterday",
        guid: "fall-2",
      ),
      CyberAdvisory(
        title: "Vulnerability in popular Browser apps",
        description: "CERT-In has observed multiple vulnerabilities in browsers which could allow remote attackers to execute arbitrary code. Users are advised to update their browsers immediately.",
        link: "https://www.cert-in.org.in",
        date: "07 Aug 2026",
        guid: "fall-3",
      ),
    ];
  }
}

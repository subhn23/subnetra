import 'dart:convert';
import 'dart:io';

/// A product and version read from a service banner.
typedef Product = ({String vendor, String name, String version});

const _patterns = [
  (r'OpenSSH[_/ ](\d+\.\d+)', 'openbsd', 'openssh'),
  (r'dropbear[_/ ](\d+\.\d+)', 'dropbear_ssh_project', 'dropbear_ssh'),
  (r'nginx/(\d+\.\d+\.\d+)', 'f5', 'nginx'),
  (r'Apache/(\d+\.\d+\.\d+)', 'apache', 'http_server'),
  (r'lighttpd/(\d+\.\d+\.\d+)', 'lighttpd', 'lighttpd'),
  (r'Microsoft-IIS/(\d+\.\d+)', 'microsoft', 'internet_information_services'),
  (r'vsFTPd (\d+\.\d+\.\d+)', 'vsftpd_project', 'vsftpd'),
  (r'ProFTPD (\d+\.\d+\.\d+)', 'proftpd', 'proftpd'),
  (r'Exim (\d+\.\d+(?:\.\d+)?)', 'exim', 'exim'),
];

Product? productOf(String banner) {
  for (final (pattern, vendor, name) in _patterns) {
    final match = RegExp(pattern, caseSensitive: false).firstMatch(banner);
    if (match != null) {
      return (vendor: vendor, name: name, version: match.group(1)!);
    }
  }
  return null;
}

typedef Cve = ({String id, double score, String summary});

/// Highest scores first.
List<Cve> parseCves(Map<String, dynamic> json) {
  final cves = <Cve>[];
  for (final item in json['vulnerabilities'] as List) {
    final cve = item['cve'] as Map<String, dynamic>;
    var score = 0.0;
    final metrics = cve['metrics'] as Map<String, dynamic>? ?? {};
    for (final key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
      final list = metrics[key] as List?;
      if (list != null && list.isNotEmpty) {
        score = (list.first['cvssData']['baseScore'] as num).toDouble();
        break;
      }
    }
    final english = (cve['descriptions'] as List).firstWhere(
      (d) => d['lang'] == 'en',
      orElse: () => {'value': ''},
    );
    cves.add((
      id: cve['id'] as String,
      score: score,
      summary: english['value'] as String,
    ));
  }
  return cves..sort((a, b) => b.score.compareTo(a.score));
}

Future<HttpClientResponse> _get(
  HttpClient client,
  Map<String, String> query,
) async {
  final request = await client.getUrl(
    Uri.https('services.nvd.nist.gov', '/rest/json/cves/2.0', query),
  );
  return request.close().timeout(const Duration(seconds: 90));
}

/// Asks NVD about one product version. Only that leaves the phone.
Future<List<Cve>> lookupCves(Product p) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  try {
    // cpeName matches this exact version. NVD answers 404 for versions it has
    // no entry for, so then fall back to the looser match.
    final cpe = 'cpe:2.3:a:${p.vendor}:${p.name}:${p.version}';
    var response = await _get(client, {'cpeName': '$cpe:*:*:*:*:*:*:*'});
    if (response.statusCode == 404) {
      await response.drain<void>();
      response = await _get(client, {'virtualMatchString': cpe});
    }
    if (response.statusCode != 200) {
      throw HttpException('NVD answered ${response.statusCode}. Try later.');
    }
    final body = await response.transform(utf8.decoder).join();
    return parseCves(jsonDecode(body) as Map<String, dynamic>);
  } finally {
    client.close();
  }
}

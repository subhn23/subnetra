import 'attack.dart';
import 'inventory.dart';
import 'scanner.dart';

/// 100 is a network with nothing to fix. Devices missing from the last scan do
/// not count.
int securityScore(Network net) {
  var score = 100;
  for (final d in net.devices.values) {
    if (d.lastSeen != net.lastScan) continue;
    for (final port in d.riskPorts) {
      score -= switch (portInfo(port)?.risk) {
        Risk.high => 10,
        Risk.medium => 3,
        _ => 0,
      };
    }
    if (!d.trusted) score -= 2;
    score -= 2 * d.findings.length;
  }
  return score < 0 ? 0 : score;
}

/// Spreadsheets run cells that start like a formula, and device names come from
/// the network, so such cells are defused.
String csvCell(String text) {
  final safe = text.startsWith(RegExp(r'[=+\-@\t\r]')) ? "'$text" : text;
  return '"${safe.replaceAll('"', '""')}"';
}

String csvReport(Network net) => [
  'ip,label,name,trusted,ports,banners,findings,first_seen,last_seen,accepted_ports',
  for (final d in net.sorted)
    [
      d.ip,
      d.label ?? '',
      d.name ?? '',
      d.trusted ? 'yes' : 'no',
      d.openPorts.join(' '),
      d.banners.entries.map((e) => '${e.key}: ${e.value}').join('; '),
      d.findings.join('; '),
      d.firstSeen.toIso8601String(),
      d.lastSeen.toIso8601String(),
      d.accepted.join(' '),
    ].map(csvCell).join(','),
].join('\r\n');

String textReport(Network net, String title, DateTime now) {
  final out = StringBuffer()
    ..writeln('Subnetra report: $title')
    ..writeln('Made ${now.toString().substring(0, 16)}')
    ..writeln('Security score ${securityScore(net)}/100')
    ..writeln(
      '${net.devices.length} devices, '
      '${net.devices.values.where((d) => !d.trusted).length} not trusted',
    );
  for (final d in net.sorted) {
    out.writeln(
      '\n${d.label ?? d.ip}${d.label == null ? '' : ' (${d.ip})'}'
      '${d.trusted ? '' : ' - not trusted'}',
    );
    for (final port in d.openPorts) {
      final info = portInfo(port);
      final technique = portTechniques[port];
      final accepted = d.accepted.contains(port);
      out.writeln(
        '  $port ${info?.service ?? 'unknown'} [${info?.risk.name ?? 'info'}]'
        '${technique == null ? '' : ' ${technique.id}'}'
        '${accepted ? ' - accepted' : ''}',
      );
      if (info != null && info.risk != Risk.info && !accepted) {
        out.writeln('    Fix: ${info.advice}');
      }
    }
    for (final finding in d.findings) {
      out.writeln('  $finding');
    }
  }
  if (net.events.isNotEmpty) {
    out.writeln('\nRecent changes');
    for (final e in net.events.reversed.take(20)) {
      out.writeln('  ${e.at.toString().substring(0, 16)} ${e.text}');
    }
  }
  return out.toString();
}

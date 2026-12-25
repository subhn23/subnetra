import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/dns_check.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/report.dart';
import 'package:subnetra/scanner.dart';

void main() {
  test('DNS check passes honest answers and flags rewritten ones', () async {
    final honest = await checkDns(resolve: (name) async => knownAnswers[name]);
    expect(honest, hasLength(4));
    expect(honest.every((r) => r.ok), isTrue);

    final hijacked = await checkDns(resolve: (_) async => ['10.0.0.1']);
    expect(hijacked.every((r) => !r.ok), isTrue);

    // Offline: nothing to say about made-up names.
    expect(await checkDns(resolve: (_) async => null), hasLength(3));
  });

  test('keeps history, scores it and writes safe reports', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = await Inventory.load(File('${dir.path}/devices.json'));
    const net = '192.168.1';
    final first = DateTime(2026);
    final later = DateTime(2026, 2);

    inventory.record(net, Host('$net.5', [80]), first);
    final network = inventory.network(net)
      ..baselined = true
      ..lastScan = later;
    inventory.record(net, Host('$net.5', [23], name: '=HYPERLINK("x")'), later);
    // A second miss, which is what closes port 80.
    inventory.record(net, Host('$net.5', [23], name: '=HYPERLINK("x")'), later);
    inventory.record(net, Host('$net.9', []), later);
    network.addScore(later, securityScore(network));
    await inventory.save();

    final again = (await inventory.reload()).network(net);
    expect(again.events.map((e) => e.text), [
      '$net.5 opened 23',
      '$net.5 closed 80',
      'New device $net.9',
    ]);
    // Telnet 10, and two untrusted devices.
    expect(again.scores.single.score, 86);
    expect(csvReport(again), contains('"\'=HYPERLINK(""x"")"'));
    expect(
      textReport(again, 'Home', later),
      contains('23 Telnet [high] T1040'),
    );
  });
}

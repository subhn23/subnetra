import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/scanner.dart';
import 'package:subnetra/subnet.dart';

void main() {
  test('finds ports answered where no device can be', () async {
    expect(decoysOf('192.168.25'), ['192.168.25.0', '192.168.25.255']);
    expect(decoysOf('10.0.0.64/26'), ['10.0.0.0', '10.0.0.255']);
    expect(decoysOf('10.0.4.0/22'), ['10.0.4.0', '10.0.7.255']);
    final found = await interceptedPorts(
      decoysOf('192.168.25'),
      [22, 80, 445],
      // 22 answers at one end only.
      open: (ip, port) async => port != 22 || ip.endsWith('.0'),
    );
    expect(found, {80, 445});
  });

  test('forgets phantoms but keeps what is real or labelled', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = await Inventory.load(File('${dir.path}/devices.json'));
    const net = '192.168.25';
    final first = DateTime(2026, 1, 1);
    final second = DateTime(2026, 1, 2);
    for (final host in [5, 6, 10]) {
      inventory.record(
        net,
        Host('$net.$host', [if (host == 10) 22, 80, 445]),
        first,
      );
    }
    final network = inventory.network(net)..baselined = true;
    network.devices['$net.6']!.label = 'Printer';

    final doubtful = inventory.ignorePorts(net, {80, 445});
    expect(doubtful, {'$net.5', '$net.6'});
    inventory.record(net, Host('$net.10', [22]), second);
    inventory.dropPhantoms(net, doubtful, second);
    expect(network.devices.keys, ['$net.6', '$net.10']);
    expect(network.devices['$net.10']!.openPorts, [22]);
    expect(network.events, isEmpty);
  });
}

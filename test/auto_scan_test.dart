import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/auto_scan.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/scanner.dart';

void main() {
  const subnet = '192.168.1';
  final key = networkKey('Home', subnet);
  late Directory dir;
  late Inventory inventory;

  setUp(() async {
    dir = Directory.systemTemp.createTempSync('subnetra');
    inventory = await Inventory.load(File('${dir.path}/devices.json'));
    inventory.record(key, Host('$subnet.1', [80]), DateTime(2026));
    inventory.network(key)
      ..baselined = true
      ..auto = true
      ..gateway = '$subnet.1'
      ..dns = ['$subnet.1']
      ..router = 'mine';
  });
  tearDown(() => dir.deleteSync(recursive: true));

  Future<({String title, String text})?> run({
    String router = 'mine',
    String dns = '$subnet.1',
    void Function()? onScan,
  }) => autoScan(
    inventory,
    findIp: () async => '$subnet.4',
    findRoute: () async => (gateway: '$subnet.1', dns: [dns]),
    print: (_) async => router,
    widget: (_, _, _) async {},
    scan: (_) {
      onScan?.call();
      return Stream.fromIterable([
        Host('$subnet.1', [23, 80]),
        Host('$subnet.9', []),
        null,
      ]);
    },
  );

  test('reports new devices and ports, and saves them', () async {
    final found = await run();
    expect(found!.title, 'Changes on Home $subnet.0/24');
    expect(found.text, contains('New device $subnet.9'));
    expect(found.text, contains('$subnet.1 opened 23'));
    final again = await inventory.reload();
    expect(again.network(key).devices['$subnet.9']!.flagged, isTrue);
  });

  test('never scans a network that does not match or was not chosen', () async {
    var scans = 0;
    expect(await run(router: 'other', onScan: () => scans++), isNull);
    expect(await run(dns: '8.8.8.8', onScan: () => scans++), isNull);
    inventory.network(key).auto = false;
    expect(await run(onScan: () => scans++), isNull);
    expect(scans, 0);
  });

  test('notices a file written by someone else', () async {
    await inventory.save();
    expect(inventory.isStale, isFalse);
    File('${dir.path}/devices.json').setLastModifiedSync(DateTime(2020));
    expect(inventory.isStale, isTrue);
  });
}

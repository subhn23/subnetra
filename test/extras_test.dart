import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/device_page.dart';
import 'package:subnetra/device_type.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/main.dart';
import 'package:subnetra/scanner.dart';

void main() {
  const net = '192.168.1';
  final first = DateTime(2026, 1, 1);
  final second = DateTime(2026, 1, 2);
  final third = DateTime(2026, 1, 3);
  late Directory dir;
  late Inventory inventory;

  setUp(() async {
    dir = Directory.systemTemp.createTempSync('subnetra');
    inventory = await Inventory.load(File('${dir.path}/devices.json'));
  });
  tearDown(() => dir.deleteSync(recursive: true));

  test('a port closes only when two scans miss it', () {
    inventory.record(net, Host('$net.5', [23, 80]), first);
    inventory.network(net).baselined = true;
    inventory.record(net, Host('$net.5', [80]), second);
    final device = inventory.network(net).devices['$net.5']!;
    expect(device.openPorts, [23, 80]);
    // Back again, so it was never gone.
    expect(inventory.record(net, Host('$net.5', [23, 80]), third).opened, []);
    inventory.record(net, Host('$net.5', [80]), third);
    inventory.record(net, Host('$net.5', [80]), third);
    expect(device.openPorts, [80]);
  });

  Device moveTo(List<int> ports, {String name = 'laptop'}) {
    inventory.record(net, Host('$net.5', [22], name: 'laptop'), first);
    final network = inventory.network(net)..baselined = true;
    network.devices['$net.5']!
      ..trusted = true
      ..label = 'Work laptop'
      ..accepted = [22]
      ..kind = 'computer';
    inventory.record(net, Host('$net.9', ports, name: name), second);
    inventory.relocate(net, second);
    return network.devices['$net.9']!;
  }

  test('a device keeps its trust when its address changes', () {
    final device = moveTo([22]);
    expect(device.trusted, isTrue);
    expect(device.label, 'Work laptop');
    expect(device.accepted, [22]);
    expect(device.flagged, isFalse);
    expect(device.firstSeen, first);
    expect(inventory.network(net).devices.keys, ['$net.9']);
    expect(
      inventory.network(net).events.single.text,
      'Work laptop moved from $net.5 to $net.9',
    );
  });

  test('a new port or another name is not taken for the same device', () {
    expect(moveTo([22, 23]).trusted, isFalse);
    expect(inventory.network(net).devices, hasLength(2));
  });

  test('the chosen type and the admin page', () {
    final device = moveTo([22], name: 'other');
    device.kind = 'printer';
    expect(typeOf(device), DeviceType.printer);
    expect(adminUrl(device), isNull);
    device.openPorts = [80, 443];
    expect(adminUrl(device), 'https://$net.9:443/');
  });

  testWidgets('starts at the real size of the network', (tester) async {
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
        findPrefix: () async => 23,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.bySemanticsLabel('Subnet size /23'), findsOneWidget);
    expect(
      find.textContaining('Scans 192.168.6.1 to 192.168.7.254'),
      findsOneWidget,
    );
  });

  testWidgets('a locked app shows nothing until unlocked', (tester) async {
    var allow = false;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('subnetra/extras'),
      (call) async => allow,
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('subnetra/extras'),
        null,
      ),
    );
    await tester.pumpWidget(
      SubnetraApp(
        locked: true,
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Unlock Subnetra'), findsOneWidget);
    expect(find.text('Scan'), findsNothing);
    allow = true;
    await tester.tap(find.text('Unlock Subnetra'));
    await tester.pumpAndSettle();
    expect(find.text('Scan'), findsWidgets);
  });
}

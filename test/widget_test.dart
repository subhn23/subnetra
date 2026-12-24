import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/main.dart';
import 'package:subnetra/scanner.dart';

void main() {
  test('only private ranges are accepted', () {
    expect(isPrivateIPv4('192.168.1.5'), isTrue);
    expect(isPrivateIPv4('172.31.0.1'), isTrue);
    expect(isPrivateIPv4('172.32.0.1'), isFalse);
    expect(isPrivateIPv4('100.64.0.1'), isFalse);
    expect(isPrivateIPv4('8.8.8.8'), isFalse);
  });

  test('subnet covers .1 to .254', () {
    final hosts = subnetHosts('192.168.1.23');
    expect(hosts.length, 254);
    expect(hosts.first, '192.168.1.1');
    expect(hosts.last, '192.168.1.254');
  });

  test(
    'reports open ports, and a refused port still counts as alive',
    () async {
      final server = await ServerSocket.bind('127.0.0.1', 0);
      final port = server.port;

      final open = await scanHost(
        '127.0.0.1',
        portList: [port],
        usePing: false,
      );
      expect(open!.openPorts, [port]);

      await server.close();
      final closed = await scanHost(
        '127.0.0.1',
        portList: [port],
        usePing: false,
      );
      expect(closed!.openPorts, isEmpty);
    },
  );

  test('host risk is the worst open port', () {
    expect(Host('x', [22, 23, 80]).risk, Risk.high);
    expect(Host('x', []).risk, Risk.info);
  });

  test('gateway candidates are unique private subnets', () {
    expect(gatewayCandidates.toSet().length, gatewayCandidates.length);
    expect(gatewayCandidates.every(isPrivateIPv4), isTrue);
  });

  test('reads a private /24 subnet', () {
    expect(parseSubnet('192.168.2.0/24'), '192.168.2');
    expect(parseSubnet(' 10.0.5 '), '10.0.5');
    expect(parseSubnet('192.168.2.77'), '192.168.2');
    expect(parseSubnet('192.168.0.0/16'), isNull);
    expect(parseSubnet('8.8.8.0/24'), isNull);
    expect(parseSubnet('192.168.300.0'), isNull);
    expect(parseSubnet('nonsense'), isNull);
  });

  test(
    'alerts after the first scan, and on a renamed trusted device',
    () async {
      final dir = Directory.systemTemp.createTempSync('subnetra');
      addTearDown(() => dir.deleteSync(recursive: true));
      final file = File('${dir.path}/devices.json');
      final inventory = await Inventory.load(file);
      const net = '192.168.1';
      final now = DateTime(2026);

      expect(
        inventory.record(net, Host('$net.1', [53], name: 'router'), now).device,
        isFalse,
      );
      inventory.network(net)
        ..baselined = true
        ..devices['$net.1']!.trusted = true;
      expect(inventory.record(net, Host('$net.9', []), now).device, isTrue);
      expect(inventory.record(net, Host('$net.9', []), now).device, isFalse);
      await inventory.save();

      final again = await Inventory.load(file);
      expect(again.network(net).baselined, isTrue);
      expect(again.network(net).devices['$net.1']!.trusted, isTrue);
      expect(
        again.record(net, Host('$net.1', [], name: 'other'), now).device,
        isTrue,
      );
      expect(again.network(net).devices['$net.1']!.trusted, isFalse);
    },
  );

  test('flags ports opened since the last scan, and keeps labels', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json');
    final inventory = await Inventory.load(file);
    const net = '192.168.1';
    const ip = '$net.5';
    final now = DateTime(2026);

    inventory.record(net, Host(ip, [80]), now);
    inventory.network(net).baselined = true;
    expect(inventory.record(net, Host(ip, [23, 80]), now).opened, [23]);
    inventory.network(net).devices[ip]!.label = 'Hall camera';
    expect(inventory.record(net, Host(ip, [23, 80]), now).opened, isEmpty);
    await inventory.save();

    final again = await Inventory.load(file);
    final device = again.network(net).devices[ip]!;
    expect(device.label, 'Hall camera');
    expect(device.newPorts, [23]);
    again.record(net, Host(ip, [80]), now);
    expect(again.network(net).devices[ip]!.newPorts, isEmpty);
  });

  test('a damaged file is set aside', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json')..writeAsStringSync('{oops');
    final inventory = await Inventory.load(file);
    expect(inventory.network('10.0.0').devices, isEmpty);
    expect(File('${file.path}.bad').existsSync(), isTrue);
  });

  testWidgets('offers the current subnet', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Scan'), findsOneWidget);
    expect(find.text('Find subnets'), findsOneWidget);
    expect(find.text('192.168.7.0/24'), findsWidgets);
  });
}

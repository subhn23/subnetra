import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/widgets.dart' show EditableText;
import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/cve.dart';
import 'package:subnetra/discovery.dart';
import 'package:subnetra/netinfo.dart';
import 'package:subnetra/probes.dart';
import 'package:subnetra/report.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/main.dart';
import 'package:subnetra/scanner.dart';
import 'package:sutra_ui/sutra_ui.dart' show LucideIcons;

void main() {
  test('only private ranges are accepted', () {
    expect(isPrivateIPv4('192.168.1.5'), isTrue);
    expect(isPrivateIPv4('172.31.0.1'), isTrue);
    expect(isPrivateIPv4('172.32.0.1'), isFalse);
    expect(isPrivateIPv4('100.64.0.1'), isFalse);
    expect(isPrivateIPv4('8.8.8.8'), isFalse);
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
    // Closed once a second scan misses it too.
    again.record(net, Host(ip, [80]), now);
    again.record(net, Host(ip, [80]), now);
    expect(again.network(net).devices[ip]!.newPorts, isEmpty);
  });

  test('accepted ports cost nothing until the device changes name', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json');
    final inventory = await Inventory.load(file);
    const net = '192.168.1';
    const ip = '$net.1';
    final now = DateTime(2026);
    inventory.record(net, Host(ip, [23, 80], name: 'router'), now);
    final network = inventory.network(net)..lastScan = now;
    final device = network.devices[ip]!..trusted = true;
    expect(securityScore(network), 87);

    inventory.accept(net, device, 23, true, now);
    expect(device.risk, Risk.medium);
    expect(securityScore(network), 97);
    await inventory.save();

    final again = await Inventory.load(file);
    expect(again.network(net).devices[ip]!.accepted, [23]);
    again.record(net, Host(ip, [23], name: 'other'), now);
    expect(again.network(net).devices[ip]!.accepted, isEmpty);
  });

  test('a deep scan finds ports and they stay watched', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    addTearDown(server.close);
    final last = await deepScan('127.0.0.1', targets: [server.port]).last;
    expect(last.open, [server.port]);
    expect(last.progress, 1);

    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json');
    final inventory = await Inventory.load(file);
    const net = '192.168.1';
    const ip = '$net.5';
    final now = DateTime(2026);
    inventory.record(net, Host(ip, [80]), now);
    inventory.network(net).baselined = true;
    final device = inventory.network(net).devices[ip]!;
    expect(inventory.addDeep(net, device, [80, 6379], {}, [], now), [6379]);
    expect(device.watched, [6379]);
    expect(device.risk, Risk.high);
    // Already known, so the next normal scan raises no alert.
    expect(inventory.record(net, Host(ip, [80, 6379]), now).opened, isEmpty);
    await inventory.save();
    final again = await Inventory.load(file);
    expect(again.network(net).devices[ip]!.watched, [6379]);
  });

  test('reads banners and matches products', () async {
    final server = await ServerSocket.bind('127.0.0.1', 0);
    server.listen((s) {
      s.write('SSH-2.0-OpenSSH_7.4p1\x07 Debian\r\n');
      s.close();
    });
    final banner = await greeting('127.0.0.1', server.port);
    await server.close();
    expect(banner, 'SSH-2.0-OpenSSH_7.4p1  Debian');
    expect(productOf(banner!)!.version, '7.4');
    expect(productOf('nginx/1.18.0 (Ubuntu)')!.vendor, 'f5');
    expect(productOf('SomethingElse'), isNull);
  });

  test('sorts CVEs by score', () {
    Map<String, dynamic> cve(String id, num score) => {
      'cve': {
        'id': id,
        'descriptions': [
          {'lang': 'en', 'value': 'x'},
        ],
        'metrics': {
          'cvssMetricV31': [
            {
              'cvssData': {'baseScore': score},
            },
          ],
        },
      },
    };
    final list = parseCves({
      'vulnerabilities': [cve('A', 5), cve('B', 9.8)],
    });
    expect(list.map((c) => c.id), ['B', 'A']);
  });

  test('judges certificates and Wi-Fi', () {
    final found = certificateFindings(
      443,
      subject: 'a',
      issuer: 'a',
      expires: DateTime(2020),
      now: DateTime(2026),
    );
    expect(found, hasLength(2));
    expect(wifiAdvice('[ESS]').single, startsWith('Open'));
    expect(wifiAdvice('[WEP][ESS]').single, startsWith('WEP'));
    expect(wifiAdvice('[WPA2-PSK-CCMP][WPS][ESS]'), hasLength(2));
    expect(wifiAdvice('[RSN-SAE-CCMP][ESS]').single, contains('WPA3'));
  });

  test('notes what a banner volunteers, without logging in', () {
    expect(bannerFindings(21, '220 Anonymous FTP ready'), hasLength(1));
    expect(bannerFindings(21, '220 vsFTPd ready'), isEmpty);
  });

  test('a ClientHello carries the version and cipher suites asked for', () {
    final hello = clientHello(2, suites: weakCipherSuites);
    // Record header says TLS 1.0 (required), the body says TLS 1.1.
    expect(hello.sublist(0, 3), [0x16, 3, 1]);
    expect(hello[9], 3);
    expect(hello[10], 2);
    final offered = {
      for (var i = 0; i + 1 < hello.length; i += 2)
        hello[i] << 8 | hello[i + 1],
    };
    expect(
      offered.intersection(weakCipherSuites.toSet()),
      weakCipherSuites.toSet(),
    );
    expect(offered.contains(0xc02f), isFalse); // a strong suite, not offered
  });

  test('reads mDNS replies and survives broken ones', () {
    // Header with one answer: a PTR pointing at _ipp._tcp
    final name = mdnsQuery().sublist(12, mdnsQuery().length - 4);
    final target = [4, ...'_ipp'.codeUnits, 4, ...'_tcp'.codeUnits, 0];
    final reply = Uint8List.fromList([
      0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, //
      ...name, 0, 12, 0, 1, 0, 0, 0, 120, 0, target.length, ...target,
    ]);
    expect(mdnsServices(reply), ['_ipp._tcp']);
    expect(mdnsServices(reply.sublist(0, 30)), isEmpty);
    // A name that points at itself.
    expect(
      mdnsServices(
        Uint8List.fromList([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12]),
      ),
      isEmpty,
    );
  });

  test('flags gateway and DNS changes, but not the first sighting', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json');
    final inventory = await Inventory.load(file);
    expect(inventory.watch('10.0.0', '10.0.0.1', ['10.0.0.1']), isEmpty);
    await inventory.save();
    final again = await Inventory.load(file);
    expect(again.watch('10.0.0', '10.0.0.1', ['10.0.0.1']), isEmpty);
    expect(again.watch('10.0.0', '10.0.0.9', ['8.8.8.8']), hasLength(2));
  });

  test('named networks on one subnet stay apart', () async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final file = File('${dir.path}/devices.json');
    final inventory = await Inventory.load(file);
    const net = '192.168.1';
    final home = networkKey('Home', net);
    final cafe = networkKey(' Cafe ', net);

    // An earlier unnamed scan takes the first name given to it, once.
    inventory.record(net, Host('$net.5', []), DateTime(2026));
    inventory.adopt(net, home);
    inventory.adopt(net, cafe);
    expect(inventory.network(home).devices, hasLength(1));
    expect(inventory.isSaved(net), isFalse);
    expect(inventory.isSaved(cafe), isFalse);

    inventory.record(cafe, Host('$net.9', []), DateTime(2026));
    inventory.remember(home, 'aa');
    inventory.remember(cafe, 'bb');
    inventory.network(networkKey('Typo', net));
    await inventory.save();

    final again = await Inventory.load(file);
    expect(again.names, ['Cafe', 'Home']);
    expect(again.keyForBssid('bb'), cafe);
    again.remember(home, 'bb');
    expect(again.keyForBssid('bb'), home);
    expect(splitKey(home), ('Home', net));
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
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byIcon(LucideIcons.radar), findsOneWidget);
    expect(find.text('Find subnets'), findsOneWidget);
    expect(find.text('192.168.7'), findsOneWidget);
    expect(find.text('Scans 192.168.7.1 to 192.168.7.254'), findsOneWidget);
  });

  testWidgets('editing the subnet keeps the keyboard', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    inventory.record('192.168.7', Host('192.168.7.9', []), DateTime(2026));
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    final field = find.byType(EditableText).last;
    await tester.tap(field);
    await tester.pumpAndSettle();
    // Not a subnet for now, so the items above the field change.
    await tester.enterText(field, '192.168.');
    await tester.pumpAndSettle();
    expect(tester.widget<EditableText>(field).focusNode.hasFocus, isTrue);
    await tester.enterText(field, '10,0,5');
    await tester.pumpAndSettle();
    expect(find.text('Scans 10.0.5.1 to 10.0.5.254'), findsOneWidget);
    await tester.tap(find.bySemanticsLabel('Subnet size /24'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('/23'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Scans 10.0.4.1 to 10.0.5.254'), findsOneWidget);

    await tester.tap(find.byIcon(LucideIcons.chevronDown).first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('192.168.7.0/24'));
    await tester.pumpAndSettle();
    expect(tester.widget<EditableText>(field).controller.text, '192.168.7');
    expect(find.bySemanticsLabel('Subnet size /24'), findsOneWidget);
  });

  testWidgets('a device opens its own page and comes back', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    inventory.record('192.168.7', Host('192.168.7.9', [23]), DateTime(2026));
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    // Telnet is open, so it counts as high risk.
    expect(find.bySemanticsLabel('1 High risk'), findsOneWidget);
    expect(find.text('192.168.7.9'), findsNothing);
    await tester.tap(find.text('Devices (1)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('192.168.7.9'));
    await tester.pumpAndSettle();
    expect(find.text('23 Telnet'), findsOneWidget);
    expect(find.byIcon(LucideIcons.radar), findsNothing);
    await tester.tap(find.byIcon(LucideIcons.arrowLeft));
    await tester.pumpAndSettle();
    expect(find.text('23 Telnet'), findsNothing);
  });

  testWidgets('accepting a port removes it from the risk count', (
    tester,
  ) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    inventory.record('192.168.7', Host('192.168.7.9', [23]), DateTime(2026));
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Devices (1)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('192.168.7.9'));
    await tester.pumpAndSettle();
    // Saving is real file work, so let it run.
    await tester.runAsync(() async {
      await tester.tap(find.text('Accept risk'));
      await inventory.save();
    });
    await tester.pumpAndSettle();
    expect(find.text('23 Telnet · accepted'), findsOneWidget);
    await tester.tap(find.byIcon(LucideIcons.arrowLeft));
    await tester.pumpAndSettle();
    expect(find.bySemanticsLabel('0 High risk'), findsOneWidget);
    expect(find.bySemanticsLabel('1 Info risk'), findsOneWidget);

    await tester.tap(find.text('Tools'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Accepted risks'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Accepted risks'));
    await tester.pumpAndSettle();
    expect(find.text('192.168.7.9 · 23 Telnet'), findsOneWidget);
    await tester.runAsync(() async {
      await tester.tap(find.byIcon(LucideIcons.undo2));
      await inventory.save();
    });
    await tester.pumpAndSettle();
    expect(find.text('192.168.7.9 · 23 Telnet'), findsNothing);
    expect(inventory.network('192.168.7').devices.values.single.accepted, []);
  });

  testWidgets('back returns to the Scan tab before leaving', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Tools'));
    await tester.pumpAndSettle();
    expect(find.byIcon(LucideIcons.radar), findsNothing);
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.byIcon(LucideIcons.radar), findsOneWidget);
  });

  testWidgets('pulling the device list asks for a new scan', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    inventory.record('192.168.7', Host('192.168.7.9', []), DateTime(2026));
    String? ip = '192.168.7.4';
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => ip,
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Devices (1)'));
    await tester.pumpAndSettle();
    // Off Wi-Fi, so no real scan starts.
    ip = null;
    await tester.drag(find.text('192.168.7.9'), const Offset(0, 300));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('Connect to Wi-Fi or Ethernet first.'), findsOneWidget);
    await tester.pumpAndSettle(const Duration(seconds: 10));
  });

  testWidgets('a risk count filters the device list', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    inventory.record('192.168.7', Host('192.168.7.8', []), DateTime(2026));
    inventory.record('192.168.7', Host('192.168.7.9', [23]), DateTime(2026));
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => null,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('High'));
    await tester.pumpAndSettle();
    expect(find.text('192.168.7.9'), findsOneWidget);
    expect(find.text('192.168.7.8'), findsNothing);
    await tester.tap(find.text('Show all 2 devices'));
    await tester.pumpAndSettle();
    expect(find.text('192.168.7.8'), findsOneWidget);

    await tester.enterText(find.byType(EditableText), 'telnet');
    await tester.pumpAndSettle();
    expect(find.text('1 of 2 devices'), findsOneWidget);
    expect(find.text('192.168.7.8'), findsNothing);
  });

  testWidgets('a known Wi-Fi fills in its name', (tester) async {
    final dir = Directory.systemTemp.createTempSync('subnetra');
    addTearDown(() => dir.deleteSync(recursive: true));
    final inventory = (await tester.runAsync(
      () => Inventory.load(File('${dir.path}/devices.json')),
    ))!;
    for (final name in ['Home', 'Cafe']) {
      final key = networkKey(name, '192.168.7');
      inventory.record(key, Host('192.168.7.9', []), DateTime(2026));
      inventory.remember(key, name);
    }
    await tester.pumpWidget(
      SubnetraApp(
        load: () async => inventory,
        findIp: () async => '192.168.7.4',
        findWifi: () async => (ssid: 'x', bssid: 'Cafe', capabilities: null),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<EditableText>(find.byType(EditableText).first)
          .controller
          .text,
      'Cafe',
    );
  });
}

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/evil_twin.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/scanner.dart';

void main() {
  const net = '192.168.1';
  late Directory dir;
  late Inventory inventory;

  setUp(() async {
    dir = Directory.systemTemp.createTempSync('subnetra');
    inventory = await Inventory.load(File('${dir.path}/devices.json'));
  });
  tearDown(() => dir.deleteSync(recursive: true));

  void add(String key) =>
      inventory.record(key, Host('$net.5', []), DateTime(2026));

  test('renames every subnet of a name, never over another list', () {
    add(networkKey('Hme', net));
    add(networkKey('Hme', '10.0.0'));
    add(networkKey('Office', net));
    expect(inventory.rename('Hme', 'Office', net), isFalse);
    expect(inventory.rename('Hme', '  ', net), isFalse);
    expect(inventory.names, ['Hme', 'Office']);
    expect(inventory.rename('Hme', 'Home', net), isTrue);
    expect(inventory.names, ['Home', 'Office']);
    expect(inventory.countOf('Home', net), 2);
    inventory.delete('Home', net);
    expect(inventory.names, ['Office']);
  });

  test('names or deletes an unnamed list', () {
    add(net);
    add('10.0.0');
    expect(inventory.rename('', 'Home', net), isTrue);
    expect(inventory.isSaved('10.0.0'), isTrue);
    inventory.delete('', '10.0.0');
    expect(inventory.isSaved('10.0.0'), isFalse);
    expect(inventory.names, ['Home']);
  });

  test('warns about new hardware or weaker security', () async {
    final home = networkKey('Home', net);
    add(home);
    inventory.remember(home, 'aa');
    inventory.network(home)
      ..ssid = 'MyWifi'
      ..security = securityLevel('[WPA2-PSK-CCMP][ESS]');
    await inventory.save();
    final saved = await inventory.reload();

    expect(
      checkTwin(saved, (ssid: 'MyWifi', bssid: 'aa', capabilities: '[WPA2]')),
      isNull,
    );
    expect(
      checkTwin(saved, (ssid: 'Other', bssid: 'zz', capabilities: '[ESS]')),
      isNull,
    );
    final open = checkTwin(saved, (
      ssid: 'MyWifi',
      bssid: 'aa',
      capabilities: '[ESS]',
    ));
    expect(open!.weaker, isTrue);
    final moved = checkTwin(saved, (
      ssid: 'MyWifi',
      bssid: 'bb',
      capabilities: null,
    ));
    expect(moved!.weaker, isFalse);

    saved.trustWifi('MyWifi', 'bb', null);
    expect(
      checkTwin(saved, (ssid: 'MyWifi', bssid: 'bb', capabilities: null)),
      isNull,
    );
  });
}

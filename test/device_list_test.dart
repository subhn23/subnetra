import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/device_list.dart';
import 'package:subnetra/device_type.dart';
import 'package:subnetra/inventory.dart';

void main() {
  Device device(int host, {List<int> ports = const [], int day = 1}) => Device(
    ip: '192.168.1.$host',
    openPorts: ports,
    firstSeen: DateTime(2026, 1, day),
    lastSeen: DateTime(2026, 1, day),
  );

  test('searches labels, addresses, types and ports', () {
    final d = device(9, ports: [23])..label = 'Hall camera';
    for (final query in ['', ' hall ', '.9', 'telnet', '23', 'printer']) {
      expect(matchesQuery(d, DeviceType.printer, query), isTrue, reason: query);
    }
    expect(matchesQuery(d, DeviceType.unknown, 'unknown'), isFalse);
  });

  test('sorts by risk or age, keeping address order for ties', () {
    final list = [
      device(1),
      device(2, ports: [23], day: 2),
      device(3, day: 3),
      device(4, ports: [23]),
    ];
    List<String> order(DeviceSort sort) => [
      for (final d in sortDevices(list, sort)) d.ip.split('.').last,
    ];
    expect(order(DeviceSort.address), ['1', '2', '3', '4']);
    expect(order(DeviceSort.risk), ['2', '4', '1', '3']);
    expect(order(DeviceSort.newest), ['3', '2', '1', '4']);
  });
}

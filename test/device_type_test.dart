import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/device_type.dart';
import 'package:subnetra/inventory.dart';

void main() {
  DeviceType type({
    String? name,
    List<int> ports = const [],
    List<String> services = const [],
  }) => typeOf(
    Device(
      ip: '192.168.1.5',
      name: name,
      openPorts: ports,
      services: services,
      firstSeen: DateTime(2026),
      lastSeen: DateTime(2026),
    ),
  );

  test('guesses from services, ports and names', () {
    expect(type(services: ['mDNS _ipp._tcp']), DeviceType.printer);
    expect(type(ports: [554]), DeviceType.camera);
    expect(type(ports: [62078]), DeviceType.phone);
    expect(type(services: ['mDNS _googlecast._tcp']), DeviceType.tv);
    expect(type(ports: [445]), DeviceType.computer);
    expect(
      type(ports: [445], services: ['mDNS _adisk._tcp']),
      DeviceType.storage,
    );
    expect(
      type(name: 'MacBook-Air', services: ['mDNS _airplay._tcp']),
      DeviceType.computer,
    );
    expect(type(ports: [22, 80]), DeviceType.unknown);
  });
}

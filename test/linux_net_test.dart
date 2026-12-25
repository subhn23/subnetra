import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/linux_net.dart';

const _table = '''
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlp3s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp5s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlp3s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
''';

void main() {
  final routes = parseRoutes(_table);

  test('reads every line of the routing table', () {
    expect(routes, hasLength(4));
    expect(addressText(routes[0].gateway), '192.168.1.1');
  });

  test('picks the default route with the lowest metric', () {
    final route = defaultRoute(routes)!;
    expect(route.iface, 'enp5s0');
    expect(addressText(route.gateway), '192.168.0.1');
  });

  test('has no default route when none is up', () {
    expect(defaultRoute(parseRoutes('Iface\n')), isNull);
  });

  test('finds the size of the network an address is on', () {
    expect(prefixFor(routes, '192.168.1.40'), 24);
    expect(prefixFor(routes, '172.17.0.2'), 16);
    expect(prefixFor(routes, '10.0.0.5'), isNull);
  });

  test('reads name servers and ignores repeats and junk', () {
    expect(
      parseNameservers(
        '# c\nnameserver 1.1.1.1\nnameserver 1.1.1.1\n'
        'nameserver ::1\nsearch lan\nnameserver 9.9.9.9\n',
      ),
      ['1.1.1.1', '9.9.9.9'],
    );
  });

  test('accepts Wi-Fi and Ethernet cards but not virtual ones', () {
    for (final ok in ['wlp3s0', 'wlan0', 'enp5s0', 'eno1', 'eth0']) {
      expect(isLanInterface(ok), isTrue, reason: ok);
    }
    for (final no in [
      'docker0',
      'veth12ab',
      'tun0',
      'tailscale0',
      'virbr0',
      'lo',
    ]) {
      expect(isLanInterface(no), isFalse, reason: no);
    }
  });
}

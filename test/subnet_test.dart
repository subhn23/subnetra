import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/subnet.dart';

void main() {
  test('reads private subnets of the offered sizes', () {
    expect(parseSubnet('192.168.2.0/24'), '192.168.2');
    expect(parseSubnet(' 10.0.5 '), '10.0.5');
    expect(parseSubnet('192.168.2.77'), '192.168.2');
    expect(parseSubnet('192.168.7', 22), '192.168.4.0/22');
    expect(parseSubnet('10.0.0.200/26'), '10.0.0.192/26');
    expect(parseSubnet('192.168.0.0/16'), isNull);
    expect(parseSubnet('192.168.0.0/'), isNull);
    expect(parseSubnet('8.8.8.0/24'), isNull);
    expect(parseSubnet('192.168.300.0'), isNull);
    expect(parseSubnet('nonsense'), isNull);
  });

  test('lists the hosts of a subnet', () {
    final normal = hostsOf('192.168.1');
    expect(normal.length, 254);
    expect(normal.first, '192.168.1.1');
    expect(normal.last, '192.168.1.254');
    final wide = hostsOf('192.168.4.0/22');
    expect(wide.length, 1022);
    expect(wide.last, '192.168.7.254');
    expect(hostsOf('10.0.0.192/30'), ['10.0.0.193', '10.0.0.194']);
    expect(inSubnet('192.168.6.9', '192.168.4.0/22'), isTrue);
    expect(inSubnet('192.168.8.1', '192.168.4.0/22'), isFalse);
    expect(cidrOf('192.168.1'), '192.168.1.0/24');
  });
}

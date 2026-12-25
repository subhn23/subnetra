import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/device_type.dart';
import 'package:subnetra/discovery.dart';
import 'package:subnetra/inventory.dart';
import 'package:subnetra/linux_net.dart';

const _arp = '''
IP address       HW type     Flags       HW address            Mask     Device
192.168.29.101   0x1         0x2         1c:f6:4c:3a:8a:1a     *        eno1
192.168.29.248   0x1         0x2         d2:45:fe:6c:a1:be     *        eno1
192.168.29.7     0x1         0x0         00:00:00:00:00:00     *        eno1
192.168.29.8     0x1         0x2         not-a-mac             *        eno1
''';

const _oui = '''
OUI/MA-L			Organization
company_id			Organization
				Address

28-6F-B9   (hex)		Nokia Shanghai Bell Co., Ltd.
286FB9     (base 16)		Nokia Shanghai Bell Co., Ltd.
				No.388 Ning Qiao Road

1C-F6-4C   (hex)		Hewlett Packard
1CF64C     (base 16)		Hewlett Packard
''';

Uint8List _txtReply(List<String> entries) {
  final rdata = [
    for (final e in entries) ...[e.length, ...latin1.encode(e)],
  ];
  return Uint8List.fromList([
    0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, //
    4, ...'test'.codeUnits, 0, 0, 16, 0, 1, 0, 0, 0, 120, 0, rdata.length,
    ...rdata,
  ]);
}

Device _device(List<String> services) => Device(
  ip: '192.168.1.5',
  openPorts: const [],
  services: services,
  firstSeen: DateTime(2026),
  lastSeen: DateTime(2026),
);

void main() {
  group('MAC address lookup (Linux)', () {
    test('reads finished neighbours and skips the rest', () {
      expect(parseArp(_arp), {
        '192.168.29.101': '1c:f6:4c:3a:8a:1a',
        '192.168.29.248': 'd2:45:fe:6c:a1:be',
      });
    });

    test('reads the registry and ignores its other lines', () {
      final vendors = parseOui(_oui);
      expect(vendors, {
        '286FB9': 'Nokia Shanghai Bell Co., Ltd.',
        '1CF64C': 'Hewlett Packard',
      });
    });

    test('names the card maker, and flags private addresses', () {
      final vendors = parseOui(_oui);
      expect(
        macNote('1c:f6:4c:3a:8a:1a', vendors),
        'Network card maker: Hewlett Packard',
      );
      expect(isPrivateMac('d2:45:fe:6c:a1:be'), isTrue);
      expect(isPrivateMac('4e:0d:c3:ab:9b:5f'), isTrue);
      expect(isPrivateMac('1c:f6:4c:3a:8a:1a'), isFalse);
      expect(macNote('d2:45:fe:6c:a1:be', vendors), contains('Private MAC'));
      expect(
        macNote('aa:bb:cc:00:00:01'.replaceFirst('aa', 'a8'), vendors),
        isNull,
      );
    });
  });

  group('model from mDNS and UPnP (shared with Android)', () {
    test('reads a printer, a Chromecast and an Apple device', () {
      expect(
        mdnsDetails(_txtReply(['ty=HP LaserJet M404', 'usb_MFG=HP', 'rp=ipp'])),
        ['Make: HP', 'Model: HP LaserJet M404'],
      );
      expect(
        mdnsDetails(_txtReply(['md=Chromecast Ultra', 'fn=Living Room'])),
        ['Model: Chromecast Ultra', 'Name: Living Room'],
      );
      // AirPlay audio's md=0,1,2 is not a model; the next key is used.
      expect(mdnsDetails(_txtReply(['md=0,1,2', 'am=Mac16,10'])), [
        'Model: Mac16,10',
      ]);
      expect(mdnsDetails(_txtReply(['md=0,1,2'])), isEmpty);
      expect(mdnsDetails(_txtReply(['model=MacBookPro18,1'])), [
        'Model: MacBookPro18,1',
      ]);
      expect(mdnsDetails(_txtReply(['product=(Brother HL-L2350DW)'])), [
        'Model: Brother HL-L2350DW',
      ]);
    });

    test('survives truncated, looping and empty packets', () {
      final reply = _txtReply(['ty=HP']);
      expect(mdnsDetails(reply.sublist(0, 25)), isEmpty);
      expect(mdnsDetails(Uint8List(0)), isEmpty);
      expect(
        mdnsDetails(
          Uint8List.fromList([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12]),
        ),
        isEmpty,
      );
    });

    test('mDNS service names are read as before', () {
      final name = mdnsQuery().sublist(12, mdnsQuery().length - 4);
      final target = [4, ...'_ipp'.codeUnits, 4, ...'_tcp'.codeUnits, 0];
      final reply = Uint8List.fromList([
        0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, //
        ...name, 0, 12, 0, 1, 0, 0, 0, 120, 0, target.length, ...target,
      ]);
      expect(mdnsServices(reply), ['_ipp._tcp']);
      // The service-list question is byte-for-byte what it was.
      expect(mdnsQuery(), [
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, //
        9, ...'_services'.codeUnits, 7, ...'_dns-sd'.codeUnits,
        4, ...'_udp'.codeUnits, 5, ...'local'.codeUnits, 0, 0, 12, 0, 1,
      ]);
      expect(mdnsQuery(['_ipp', '_tcp', 'local']), [
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, //
        4, ...'_ipp'.codeUnits, 4, ...'_tcp'.codeUnits,
        5, ...'local'.codeUnits, 0, 0, 12, 0, 1,
      ]);
    });

    test('reads a UPnP description', () {
      const xml = '''
<root><device><friendlyName>Den &amp; TV</friendlyName>
<manufacturer>Samsung Electronics</manufacturer>
<modelName>UE55</modelName><modelNumber>AU8000</modelNumber></device></root>''';
      expect(upnpDetails(xml), [
        'Make: Samsung Electronics',
        'Model: UE55 AU8000',
        'Name: Den & TV',
      ]);
      expect(upnpDetails('not xml'), isEmpty);
      expect(
        ssdpLocation(
          'HTTP/1.1 200 OK\r\nLOCATION: http://1.2.3.4:80/d.xml\r\n',
        ),
        'http://1.2.3.4:80/d.xml',
      );
    });

    test(
      'only follows a UPnP address that points back at the sender',
      () async {
        expect(
          await upnpDescription('192.168.1.5', 'http://10.0.0.9/d.xml'),
          isEmpty,
        );
        expect(
          await upnpDescription('192.168.1.5', 'https://192.168.1.5/d.xml'),
          isEmpty,
        );
        expect(
          await upnpDescription('192.168.1.5', 'file:///etc/passwd'),
          isEmpty,
        );
        expect(await upnpDescription('192.168.1.5', 'garbage'), isEmpty);
      },
    );
  });

  group('device type', () {
    test('uses the maker only as a last resort', () {
      expect(typeOf(_device(['Make: Hikvision'])), DeviceType.camera);
      expect(
        typeOf(_device(['Network card maker: Synology Incorporated'])),
        DeviceType.storage,
      );
      // A stronger signal wins over the maker.
      expect(
        typeOf(_device(['mDNS _ipp._tcp', 'Make: Hikvision'])),
        DeviceType.printer,
      );
    });

    test('a model beats the services it announces', () {
      for (final mac in [
        'Mac16,10',
        'MacBookPro18,1',
        'iMac21,1',
        'Macmini9,1',
      ]) {
        expect(
          typeOf(_device(['mDNS _airplay._tcp', 'Model: $mac'])),
          DeviceType.computer,
          reason: mac,
        );
      }
      expect(
        typeOf(_device(['mDNS _googlecast._tcp', 'Model: Google Nest Mini'])),
        DeviceType.speaker,
      );
      // Not a Mac, not a speaker: the services still decide.
      expect(
        typeOf(_device(['mDNS _airplay._tcp', 'Model: AppleTV6,2'])),
        DeviceType.tv,
      );
      expect(
        typeOf(_device(['mDNS _googlecast._tcp', 'Model: Chromecast Ultra'])),
        DeviceType.tv,
      );
    });

    test('is unchanged when no maker or model is known', () {
      expect(typeOf(_device(const [])), DeviceType.unknown);
      expect(typeOf(_device(['mDNS _ipp._tcp'])), DeviceType.printer);
    });
  });

  group('model on the device row', () {
    test('picks the announced model and skips cast groups', () {
      expect(modelOf(_device(['Model: Google Nest Mini'])), 'Google Nest Mini');
      expect(
        modelOf(
          _device(['Model: Google Cast Group', 'Model: Lenovo Smart Clock']),
        ),
        'Lenovo Smart Clock',
      );
      expect(modelOf(_device(['Model: Google Cast Group'])), isNull);
    });

    test('is absent when nothing was announced', () {
      expect(modelOf(_device(const [])), isNull);
      expect(modelOf(_device(['mDNS _ipp._tcp', 'Make: HP'])), isNull);
    });
  });
}

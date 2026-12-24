// Kept apart from the widget tests, which block real network requests.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/port_audit.dart';

void main() {
  test('reads port forwards from a router, using only Get actions', () async {
    const type = 'urn:schemas-upnp-org:service:WANIPConnection:1';
    final actions = <String>[];
    final router = await HttpServer.bind('127.0.0.1', 0);
    router.listen((request) async {
      final body = await utf8.decodeStream(request);
      final action = request.headers.value('SOAPAction') ?? '';
      var status = 200;
      var reply =
          '<root><service><serviceType>$type</serviceType>'
          '<controlURL>/ctl</controlURL></service></root>';
      if (action.isNotEmpty) {
        actions.add(action.split('#').last.replaceAll('"', ''));
        if (action.contains('ExternalIP')) {
          reply = '<NewExternalIPAddress>100.70.1.2</NewExternalIPAddress>';
        } else if (body.contains('Index>0<')) {
          reply =
              '<NewExternalPort>2323</NewExternalPort>'
              '<NewProtocol>TCP</NewProtocol>'
              '<NewInternalPort>23</NewInternalPort>'
              '<NewInternalClient>192.168.1.9</NewInternalClient>'
              '<NewEnabled>1</NewEnabled>'
              '<NewPortMappingDescription>a &amp; b</NewPortMappingDescription>';
        } else {
          status = 500;
          reply = '<errorCode>713</errorCode>';
        }
      }
      request.response
        ..statusCode = status
        ..write(reply);
      await request.response.close();
    });

    final audit = await readForwards(
      Uri.parse('http://127.0.0.1:${router.port}/desc.xml'),
    );
    await router.close();
    expect(audit.forwards.single.externalPort, 2323);
    expect(audit.forwards.single.internalPort, 23);
    expect(audit.forwards.single.description, 'a & b');
    expect(behindAnotherNat(audit.externalIp!), isTrue);
    expect(behindAnotherNat('8.8.8.8'), isFalse);
    expect(actions.every((a) => a.startsWith('Get')), isTrue);
  });

  test('a router reply cannot point the app elsewhere', () {
    Uri? from(String url) =>
        descriptionUrl('HTTP/1.1 200 OK\r\nLOCATION: $url\r\n', '10.0.0.1');
    expect(from('http://10.0.0.1:5000/a.xml'), isNotNull);
    expect(from('http://example.com/a.xml'), isNull);
    expect(from('http://10.0.0.9/a.xml'), isNull);
    expect(from('file:///etc/hosts'), isNull);
  });
}

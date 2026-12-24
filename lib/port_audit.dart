import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'probes.dart';
import 'scanner.dart';

/// One port the router forwards from the internet to a device inside.
typedef Forward = ({
  int externalPort,
  String protocol,
  String internalIp,
  int internalPort,
  String description,
  bool enabled,
});

typedef Audit = ({String? externalIp, List<Forward> forwards});

/// The text inside the first `<tag>`, or an empty string.
String xmlValue(String xml, String tag) {
  final match = RegExp('<(?:\\w+:)?$tag(?:\\s[^>]*)?>([^<]*)</(?:\\w+:)?$tag>')
      .firstMatch(xml);
  return (match?.group(1) ?? '')
      .replaceAll('&lt;', '<')
      .replaceAll('&gt;', '>')
      .replaceAll('&quot;', '"')
      .replaceAll('&apos;', "'")
      .replaceAll('&amp;', '&')
      .trim();
}

/// Where the router says its description is. Null unless the address is on the
/// router itself, so a reply cannot send the app anywhere else.
Uri? descriptionUrl(String reply, String routerIp) {
  final match = RegExp(
    r'^location:(.*)$',
    multiLine: true,
    caseSensitive: false,
  ).firstMatch(reply);
  final url = Uri.tryParse(match?.group(1)?.trim() ?? '');
  return url != null && url.scheme == 'http' && url.host == routerIp
      ? url
      : null;
}

/// Asks the router, and only the router, whether it speaks UPnP.
Future<Uri?> findRouter(
  String gateway, {
  Duration wait = const Duration(seconds: 3),
}) async {
  final found = Completer<Uri?>();
  RawDatagramSocket? socket;
  try {
    socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
    final s = socket;
    s.listen((event) {
      if (event != RawSocketEvent.read) return;
      final datagram = s.receive();
      if (datagram == null || datagram.address.address != gateway) return;
      final url = descriptionUrl(latin1.decode(datagram.data), gateway);
      if (url != null && !found.isCompleted) found.complete(url);
    }, onError: (_) {});
    for (final version in [1, 2]) {
      s.send(
        utf8.encode(
          'M-SEARCH * HTTP/1.1\r\n'
          'HOST: 239.255.255.250:1900\r\n'
          'MAN: "ssdp:discover"\r\n'
          'MX: 2\r\n'
          'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:$version'
          '\r\n\r\n',
        ),
        InternetAddress('239.255.255.250'),
        1900,
      );
    }
    return await found.future.timeout(wait, onTimeout: () => null);
  } finally {
    socket?.close();
  }
}

Future<(int, String)> _fetch(
  HttpClient client,
  Uri url, {
  String? soapAction,
  String? body,
}) async {
  const limit = Duration(seconds: 5);
  final request = await client
      .openUrl(body == null ? 'GET' : 'POST', url)
      .timeout(limit);
  request.followRedirects = false;
  if (body != null) {
    request.headers
      ..set('content-type', 'text/xml; charset="utf-8"')
      ..set('SOAPAction', '"$soapAction"');
    request.contentLength = utf8.encode(body).length;
    request.write(body);
  }
  final response = await request.close().timeout(limit);
  final bytes = <int>[];
  await for (final chunk in response.timeout(limit)) {
    bytes.addAll(chunk);
    if (bytes.length > 256 * 1024) {
      throw const HttpException('The router sent too much data.');
    }
  }
  return (response.statusCode, utf8.decode(bytes, allowMalformed: true));
}

/// Reads the router's forwarding table. Only "Get" actions are ever sent.
Future<Audit> readForwards(Uri description) async {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 5)
    // Never send a request for the router through a proxy.
    ..findProxy = (_) => 'DIRECT';
  try {
    final (_, xml) = await _fetch(client, description);
    String? type;
    Uri? control;
    for (final block in RegExp(
      r'<service>(.*?)</service>',
      dotAll: true,
    ).allMatches(xml)) {
      final service = block.group(1)!;
      final kind = xmlValue(service, 'serviceType');
      if (kind.contains(':WANIPConnection:') ||
          kind.contains(':WANPPPConnection:')) {
        type = kind;
        control = description.resolve(xmlValue(service, 'controlURL'));
        break;
      }
    }
    if (control == null || control.host != description.host) {
      throw const HttpException('The router does not list its port forwards.');
    }

    Future<(int, String)> call(
      String action, [
      String arguments = '',
    ]) => _fetch(
      client,
      control!,
      soapAction: '$type#$action',
      body:
          '<?xml version="1.0"?>'
          '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
          's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
          '<s:Body><u:$action xmlns:u="$type">$arguments</u:$action></s:Body>'
          '</s:Envelope>',
    );

    final (ipStatus, ipReply) = await call('GetExternalIPAddress');
    final externalIp = ipStatus == 200
        ? clean(xmlValue(ipReply, 'NewExternalIPAddress'))
        : '';

    final forwards = <Forward>[];
    // The table is read by position until the router says there is no more.
    for (var i = 0; i < 256; i++) {
      final (status, reply) = await call(
        'GetGenericPortMappingEntry',
        '<NewPortMappingIndex>$i</NewPortMappingIndex>',
      );
      if (status != 200) {
        final code = xmlValue(reply, 'errorCode');
        // 713: index out of range. 714: no such entry.
        if (code == '713' || code == '714') break;
        throw HttpException(
          'The router refused to list forwards (error ${clean(code)}).',
        );
      }
      forwards.add((
        externalPort: int.tryParse(xmlValue(reply, 'NewExternalPort')) ?? 0,
        protocol: clean(xmlValue(reply, 'NewProtocol')),
        internalIp: clean(xmlValue(reply, 'NewInternalClient')),
        internalPort: int.tryParse(xmlValue(reply, 'NewInternalPort')) ?? 0,
        description: clean(xmlValue(reply, 'NewPortMappingDescription')),
        enabled: xmlValue(reply, 'NewEnabled') != '0',
      ));
    }
    return (
      externalIp: externalIp.isEmpty ? null : externalIp,
      forwards: forwards,
    );
  } finally {
    client.close(force: true);
  }
}

/// True if the router's own "public" address is not reachable from the
/// internet, which usually means the provider shares one between customers.
bool behindAnotherNat(String ip) {
  final p = ip.split('.').map(int.tryParse).toList();
  return isPrivateIPv4(ip) ||
      (p.length == 4 && p[0] == 100 && (p[1] ?? 0) >= 64 && p[1]! <= 127);
}

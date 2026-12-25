import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'probes.dart';

/// Asks the local network who offers what, using mDNS and SSDP (UPnP). Both
/// reach only the phone's own subnet. Returns descriptions by IP address.
Future<Map<String, Set<String>>> discover({
  Duration wait = const Duration(seconds: 3),
}) async {
  final found = <String, Set<String>>{};
  void add(String ip, String text) => (found[ip] ??= {}).add(text);

  Future<void> ask(
    String group,
    int port,
    List<List<int>> queries,
    void Function(Uint8List, String) read,
  ) async {
    RawDatagramSocket? socket;
    try {
      // Sent from an ordinary port, so devices reply straight to the phone.
      socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      final s = socket;
      s.listen((event) {
        if (event != RawSocketEvent.read) return;
        final datagram = s.receive();
        if (datagram != null) read(datagram.data, datagram.address.address);
      }, onError: (_) {});
      for (final query in queries) {
        s.send(query, InternetAddress(group), port);
      }
      await Future<void>.delayed(wait);
    } on SocketException {
      // Multicast unavailable: the port scan still runs.
    } finally {
      socket?.close();
    }
  }

  final locations = <String, String>{};
  await Future.wait([
    // The list of services, then the common ones by name, whose replies carry
    // the device's own description (model, friendly name).
    ask(
      '224.0.0.251',
      5353,
      [
        mdnsQuery(),
        for (final type in _mdnsTypes) mdnsQuery(type.split('.')..add('local')),
      ],
      (data, ip) {
        for (final service in mdnsServices(data)) {
          add(ip, 'mDNS $service');
        }
        for (final line in mdnsDetails(data)) {
          add(ip, line);
        }
      },
    ),
    ask('239.255.255.250', 1900, [utf8.encode(_search)], (data, ip) {
      final reply = latin1.decode(data);
      final server = ssdpServer(reply);
      add(ip, server == null ? 'UPnP device' : 'UPnP $server');
      final location = ssdpLocation(reply);
      if (location != null) locations.putIfAbsent(ip, () => location);
    }),
  ]);
  await Future.wait([
    for (final e in locations.entries)
      () async {
        for (final line in await upnpDescription(e.key, e.value)) {
          add(e.key, line);
        }
      }(),
  ]);
  return found;
}

/// Service types asked for by name, because their replies describe the device.
const _mdnsTypes = [
  '_airplay._tcp',
  '_googlecast._tcp',
  '_ipp._tcp',
  '_printer._tcp',
  '_raop._tcp',
  '_hap._tcp',
  '_companion-link._tcp',
  '_device-info._tcp',
];

const _search =
    'M-SEARCH * HTTP/1.1\r\n'
    'HOST: 239.255.255.250:1900\r\n'
    'MAN: "ssdp:discover"\r\n'
    'MX: 2\r\n'
    'ST: ssdp:all\r\n\r\n';

String? ssdpServer(String reply) {
  final match = RegExp(
    r'^server:(.*)$',
    multiLine: true,
    caseSensitive: false,
  ).firstMatch(reply);
  final server = clean(match?.group(1) ?? '');
  return server.isEmpty ? null : server;
}

/// Where a UPnP device describes itself, from its reply to the search.
String? ssdpLocation(String reply) {
  final match = RegExp(
    r'^location:(.*)$',
    multiLine: true,
    caseSensitive: false,
  ).firstMatch(reply);
  final location = (match?.group(1) ?? '').trim();
  return location.isEmpty ? null : location;
}

/// Fetches a UPnP device's description and reads its maker and model. The
/// address came from the network, so it is only followed when it points back
/// at the device that sent it, over plain HTTP, with a small reply.
Future<List<String>> upnpDescription(String ip, String location) async {
  final uri = Uri.tryParse(location);
  if (uri == null || uri.scheme != 'http' || uri.host != ip) return const [];
  if (uri.hasPort && (uri.port < 1 || uri.port > 65535)) return const [];
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 2);
  try {
    final request = await client
        .getUrl(uri)
        .timeout(const Duration(seconds: 2));
    request.followRedirects = false;
    final response = await request.close().timeout(const Duration(seconds: 2));
    if (response.statusCode != 200) return const [];
    final body = BytesBuilder(copy: false);
    await for (final chunk in response.timeout(const Duration(seconds: 2))) {
      body.add(chunk);
      if (body.length > 65536) return const [];
    }
    return upnpDetails(latin1.decode(body.takeBytes()));
  } on Exception {
    return const [];
  } finally {
    client.close(force: true);
  }
}

/// Maker, model and friendly name from a UPnP device description (XML).
List<String> upnpDetails(String xml) {
  String? tag(String name) {
    final m = RegExp(
      '<$name>([^<]*)</$name>',
      caseSensitive: false,
    ).firstMatch(xml);
    final text = clean(
      (m?.group(1) ?? '')
          .replaceAll('&amp;', '&')
          .replaceAll('&lt;', '<')
          .replaceAll('&gt;', '>')
          .replaceAll('&quot;', '"')
          .replaceAll('&apos;', "'"),
    );
    return text.isEmpty ? null : text;
  }

  final model = tag('modelName');
  final number = tag('modelNumber');
  return [
    if (tag('manufacturer') case final maker?) 'Make: $maker',
    if (model != null)
      'Model: ${number == null || model.contains(number) ? model : '$model $number'}',
    if (tag('friendlyName') case final name?) 'Name: $name',
  ];
}

/// A PTR question for `_services._dns-sd._udp.local`, the list of services, or
/// for another service type when its labels are given.
List<int> mdnsQuery([
  List<String> labels = const ['_services', '_dns-sd', '_udp', 'local'],
]) => [
  0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, //
  for (final label in labels) ...[label.length, ...ascii.encode(label)],
  0, 0, 12, 0, 1,
];

/// Reads a name at [start], following compression pointers. Returns the name
/// and where the next field begins.
(String, int) _readName(Uint8List data, int start) {
  final view = ByteData.sublistView(data);
  final labels = <String>[];
  var i = start;
  int? end;
  var jumps = 0;
  while (data[i] != 0) {
    if (data[i] & 0xc0 == 0xc0) {
      if (++jumps > 10) throw const FormatException('pointer loop');
      end ??= i + 2;
      i = view.getUint16(i) & 0x3fff;
      continue;
    }
    labels.add(latin1.decode(data.sublist(i + 1, i + 1 + data[i])));
    i += data[i] + 1;
  }
  return (labels.join('.'), end ?? i + 1);
}

/// Service types named in a reply, such as `_ipp._tcp`. Malformed packets give
/// whatever was readable before the damage.
List<String> mdnsServices(Uint8List data) {
  final services = <String>[];
  try {
    final view = ByteData.sublistView(data);
    var at = 12;
    for (var q = 0; q < view.getUint16(4); q++) {
      at = _readName(data, at).$2 + 4;
    }
    for (var a = 0; a < view.getUint16(6); a++) {
      final next = _readName(data, at).$2;
      final type = view.getUint16(next);
      final length = view.getUint16(next + 8);
      if (type == 12) {
        var service = _readName(data, next + 10).$1;
        if (service.endsWith('.local')) {
          service = service.substring(0, service.length - 6);
        }
        services.add(clean(service));
      }
      at = next + 10 + length;
    }
  } on RangeError {
    // Truncated packet.
  } on FormatException {
    // Looping pointer.
  }
  return services;
}

/// Maker, model and friendly name from the TXT records of a reply (answers
/// and the extra records devices attach). Damaged packets give what was read.
List<String> mdnsDetails(Uint8List data) {
  final texts = <String>[];
  try {
    final view = ByteData.sublistView(data);
    var at = 12;
    for (var q = 0; q < view.getUint16(4); q++) {
      at = _readName(data, at).$2 + 4;
    }
    final records = view.getUint16(6) + view.getUint16(8) + view.getUint16(10);
    for (var r = 0; r < records; r++) {
      final next = _readName(data, at).$2;
      final type = view.getUint16(next);
      final length = view.getUint16(next + 8);
      final start = next + 10;
      if (type == 16) {
        var i = start;
        while (i < start + length) {
          final size = data[i];
          if (size > 0) {
            texts.add(latin1.decode(data.sublist(i + 1, i + 1 + size)));
          }
          i += size + 1;
        }
      }
      at = start + length;
    }
  } on RangeError {
    // Truncated packet.
  } on FormatException {
    // Looping pointer.
  }
  return txtDetails(texts);
}

/// Picks the maker, model and name out of `key=value` TXT entries. Printers,
/// Chromecasts, AirPlay and HomeKit devices each use their own keys.
List<String> txtDetails(List<String> entries) {
  final values = <String, String>{};
  for (final entry in entries) {
    final i = entry.indexOf('=');
    if (i <= 0) continue;
    values.putIfAbsent(
      entry.substring(0, i).toLowerCase(),
      () => clean(entry.substring(i + 1)),
    );
  }
  String? first(List<String> keys) {
    for (final key in keys) {
      var v = values[key];
      if (v != null && v.startsWith('(') && v.endsWith(')')) {
        v = v.substring(1, v.length - 1).trim();
      }
      // AirPlay audio puts a list of numbers (0,1,2) in `md`: not a model.
      if (v != null && v.isNotEmpty && !RegExp(r'^[\d, ]+$').hasMatch(v)) {
        return v;
      }
    }
    return null;
  }

  final maker = first(['usb_mfg', 'manufacturer']);
  final model = first(['usb_mdl', 'ty', 'md', 'model', 'am', 'product']);
  final name = first(['fn']);
  return [
    if (maker != null) 'Make: $maker',
    if (model != null) 'Model: $model',
    if (name != null) 'Name: $name',
  ];
}

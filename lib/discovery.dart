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
    List<int> query,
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
      s.send(query, InternetAddress(group), port);
      await Future<void>.delayed(wait);
    } on SocketException {
      // Multicast unavailable: the port scan still runs.
    } finally {
      socket?.close();
    }
  }

  await Future.wait([
    ask('224.0.0.251', 5353, mdnsQuery(), (data, ip) {
      for (final service in mdnsServices(data)) {
        add(ip, 'mDNS $service');
      }
    }),
    ask('239.255.255.250', 1900, utf8.encode(_search), (data, ip) {
      final server = ssdpServer(latin1.decode(data));
      add(ip, server == null ? 'UPnP device' : 'UPnP $server');
    }),
  ]);
  return found;
}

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

/// A PTR question for `_services._dns-sd._udp.local`, the list of services.
List<int> mdnsQuery() => [
  0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, //
  for (final label in ['_services', '_dns-sd', '_udp', 'local']) ...[
    label.length,
    ...ascii.encode(label),
  ],
  0, 0, 12, 0, 1,
];

/// Service types named in a reply, such as `_ipp._tcp`. Malformed packets give
/// whatever was readable before the damage.
List<String> mdnsServices(Uint8List data) {
  final services = <String>[];
  try {
    final view = ByteData.sublistView(data);
    var at = 12;

    // Reads a name at [start], following compression pointers.
    (String, int) name(int start) {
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

    for (var q = 0; q < view.getUint16(4); q++) {
      at = name(at).$2 + 4;
    }
    for (var a = 0; a < view.getUint16(6); a++) {
      final next = name(at).$2;
      final type = view.getUint16(next);
      final length = view.getUint16(next + 8);
      if (type == 12) {
        var service = name(next + 10).$1;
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

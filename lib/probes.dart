import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

const _greetingPorts = [21, 22, 25, 110, 143];
const _httpPorts = [80, 8080];
const _tlsPorts = [443, 8443];

/// What one host's open services say about themselves.
typedef Inspection = ({Map<int, String> banners, List<String> findings});

/// Text from the network is untrusted: keep printable characters, and not many.
String clean(String text) {
  final line = text.replaceAll(RegExp(r'[^\x20-\x7e]'), ' ').trim();
  return line.length > 100 ? line.substring(0, 100) : line;
}

Future<Inspection> inspect(String ip, List<int> openPorts) async {
  final banners = <int, String>{};
  final findings = <String>[];
  await Future.wait([
    for (final port in openPorts)
      () async {
        if (_greetingPorts.contains(port)) {
          final text = await greeting(ip, port);
          if (text != null) {
            banners[port] = text;
            findings.addAll(bannerFindings(port, text));
          }
        } else if (_httpPorts.contains(port)) {
          final text = await serverHeader(ip, port);
          if (text != null) banners[port] = text;
        } else if (_tlsPorts.contains(port)) {
          final tls = await checkTls(ip, port);
          if (tls.server != null) banners[port] = tls.server!;
          findings.addAll(tls.findings);
        }
      }(),
  ]);
  findings.sort();
  return (banners: banners, findings: findings);
}

/// What a plain-text banner volunteers on its own, unprompted: nothing is
/// sent to log in or guess a password.
List<String> bannerFindings(int port, String banner) {
  final lower = banner.toLowerCase();
  return [
    if (lower.contains('anonymous'))
      '$port: banner mentions anonymous access. Confirm that is intended.',
  ];
}

/// Reads until [done] accepts the text, the peer closes, or time runs out.
Future<String> _read(
  Socket socket,
  bool Function(String) done,
  Duration timeout,
) async {
  final text = StringBuffer();
  final finished = Completer<void>();
  void finish([Object? _]) {
    if (!finished.isCompleted) finished.complete();
  }

  final sub = socket.listen(
    (bytes) {
      text.write(latin1.decode(bytes));
      if (text.length > 4096 || done(text.toString())) finish();
    },
    onError: finish,
    onDone: finish,
  );
  await finished.future.timeout(timeout, onTimeout: finish);
  unawaited(sub.cancel());
  return text.toString();
}

/// The line an SSH, FTP or mail server sends on connect.
Future<String?> greeting(
  String ip,
  int port, {
  Duration timeout = const Duration(seconds: 2),
}) async {
  Socket? socket;
  try {
    socket = await Socket.connect(ip, port, timeout: timeout);
    final text = await _read(socket, (t) => t.contains('\n'), timeout);
    final line = clean(text.split('\n').first);
    return line.isEmpty ? null : line;
  } on IOException {
    return null;
  } finally {
    socket?.destroy();
  }
}

Future<String?> _head(Socket socket, String ip, Duration timeout) async {
  socket.write('HEAD / HTTP/1.0\r\nHost: $ip\r\nConnection: close\r\n\r\n');
  final text = await _read(socket, (t) => t.contains('\r\n\r\n'), timeout);
  final match = RegExp(
    r'^server:(.*)$',
    multiLine: true,
    caseSensitive: false,
  ).firstMatch(text);
  final server = clean(match?.group(1) ?? '');
  return server.isEmpty ? null : server;
}

Future<String?> serverHeader(
  String ip,
  int port, {
  Duration timeout = const Duration(seconds: 2),
}) async {
  Socket? socket;
  try {
    socket = await Socket.connect(ip, port, timeout: timeout);
    return await _head(socket, ip, timeout);
  } on IOException {
    return null;
  } finally {
    socket?.destroy();
  }
}

/// The fingerprint of the certificate on a port, or an empty string.
Future<String> certificateOf(String ip, int port) async {
  SecureSocket? socket;
  try {
    // Accept any certificate: it is only compared, and nothing is sent.
    socket = await SecureSocket.connect(
      ip,
      port,
      timeout: const Duration(seconds: 3),
      onBadCertificate: (_) => true,
    );
    final sha1 = socket.peerCertificate?.sha1 ?? const <int>[];
    return sha1.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  } on IOException {
    return '';
  } finally {
    socket?.destroy();
  }
}

/// Certificate problems and outdated TLS versions.
Future<({String? server, List<String> findings})> checkTls(
  String ip,
  int port, {
  Duration timeout = const Duration(seconds: 3),
}) async {
  final findings = <String>[];
  String? server;
  SecureSocket? socket;
  try {
    // Accept any certificate: the point is to inspect it, and nothing private
    // is sent over this connection.
    socket = await SecureSocket.connect(
      ip,
      port,
      timeout: timeout,
      onBadCertificate: (_) => true,
    );
    final cert = socket.peerCertificate;
    if (cert != null) {
      findings.addAll(
        certificateFindings(
          port,
          subject: cert.subject,
          issuer: cert.issuer,
          expires: cert.endValidity,
          now: DateTime.now(),
        ),
      );
    }
    server = await _head(socket, ip, timeout);
  } on IOException {
    // No modern handshake. The version probes below still apply.
  } finally {
    socket?.destroy();
  }
  for (final (minor, name) in [(0, 'SSLv3'), (1, 'TLS 1.0'), (2, 'TLS 1.1')]) {
    if (await acceptsTls(ip, port, minor, timeout: timeout)) {
      findings.add('$port: accepts outdated $name. Turn it off.');
    }
  }
  if (await acceptsWeakCiphers(ip, port, timeout: timeout)) {
    findings.add(
      '$port: will negotiate a weak cipher (RC4, DES, 3DES or none). '
      'Restrict it to strong ciphers only.',
    );
  }
  return (server: server, findings: findings);
}

List<String> certificateFindings(
  int port, {
  required String subject,
  required String issuer,
  required DateTime expires,
  required DateTime now,
}) => [
  if (expires.isBefore(now))
    '$port: certificate expired on ${expires.toString().substring(0, 10)}.',
  if (subject == issuer)
    '$port: self-signed certificate. Normal on many routers, '
        'but it cannot prove who you are talking to.',
];

/// Offers only TLS 1.[minor - 1] and reports whether the server takes it.
/// The platform's TLS library will not offer these versions, so the first
/// message of the handshake is written by hand.
Future<bool> acceptsTls(
  String ip,
  int port,
  int minor, {
  Duration timeout = const Duration(seconds: 3),
}) async {
  final reply = await _hello(ip, port, clientHello(minor), timeout);
  return reply != null &&
      reply.codeUnitAt(9) == 3 &&
      reply.codeUnitAt(10) == minor;
}

/// Suites with no encryption, export-grade or long-broken ciphers: the kind
/// a strong server refuses outright.
const weakCipherSuites = [
  0x0001, 0x0002, // NULL
  0x0003, 0x0006, 0x0008, // export RC4/RC2/DES
  0x0004, 0x0005, // RC4
  0x0009, 0x000a, // DES, 3DES
];

/// True if the server accepts TLS 1.2 offering only [weakCipherSuites]: it
/// must then have chosen one of them. Nothing is sent beyond the handshake.
Future<bool> acceptsWeakCiphers(
  String ip,
  int port, {
  Duration timeout = const Duration(seconds: 3),
}) async {
  final reply = await _hello(
    ip,
    port,
    clientHello(3, suites: weakCipherSuites),
    timeout,
  );
  return reply != null;
}

/// Sends a ClientHello and returns the reply if it is a ServerHello, up to
/// the chosen protocol version. Null on any other reply, or none.
Future<String?> _hello(
  String ip,
  int port,
  Uint8List hello,
  Duration timeout,
) async {
  Socket? socket;
  try {
    socket = await Socket.connect(ip, port, timeout: timeout);
    socket.add(hello);
    // Record header (5), handshake header (4), then the chosen version.
    final reply = await _read(socket, (t) => t.length >= 11, timeout);
    return reply.length >= 11 &&
            reply.codeUnitAt(0) == 0x16 && // handshake
            reply.codeUnitAt(5) ==
                0x02 // ServerHello
        ? reply
        : null;
  } on IOException {
    return null;
  } finally {
    socket?.destroy();
  }
}

const _normalSuites = [0xc014, 0xc013, 0xc00a, 0xc009, 0x35, 0x2f, 0x0a];

Uint8List clientHello(int minor, {List<int> suites = _normalSuites}) {
  List<int> u16(int n) => [n >> 8, n & 0xff];
  List<int> sized(List<int> data) => [...u16(data.length), ...data];
  final random = Random.secure();
  final extensions = [
    ...u16(10), ...sized(sized([...u16(29), ...u16(23), ...u16(24)])), // curves
    ...u16(11), ...sized([1, 0]), // uncompressed points
  ];
  final body = [
    3, minor,
    for (var i = 0; i < 32; i++) random.nextInt(256),
    0, // no session id
    ...sized([for (final suite in suites) ...u16(suite)]),
    1, 0, // no compression
    ...sized(extensions),
  ];
  final handshake = [1, 0, ...u16(body.length), ...body];
  return Uint8List.fromList([0x16, 3, 1, ...sized(handshake)]);
}

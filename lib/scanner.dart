import 'dart:async';
import 'dart:io';

enum Risk { info, medium, high }

class PortInfo {
  const PortInfo(this.service, this.risk, this.advice);
  final String service;
  final Risk risk;
  final String advice;
}

const ports = <int, PortInfo>{
  21: PortInfo(
    'FTP',
    Risk.high,
    'Sends passwords in clear text. Use SFTP or disable it.',
  ),
  22: PortInfo('SSH', Risk.info, 'Use key login and keep it updated.'),
  23: PortInfo(
    'Telnet',
    Risk.high,
    'Unencrypted remote login. Disable it and use SSH.',
  ),
  25: PortInfo('SMTP', Risk.medium, 'Check that it is not an open relay.'),
  53: PortInfo(
    'DNS',
    Risk.info,
    'Expected on a router. Check it on other devices.',
  ),
  80: PortInfo(
    'HTTP',
    Risk.medium,
    'Unencrypted web page. Do not sign in over it.',
  ),
  139: PortInfo('NetBIOS', Risk.medium, 'Disable file sharing if unused.'),
  443: PortInfo('HTTPS', Risk.info, 'Keep the device firmware updated.'),
  445: PortInfo(
    'SMB',
    Risk.high,
    'Disable SMBv1, patch, and limit who can connect.',
  ),
  554: PortInfo(
    'RTSP',
    Risk.medium,
    'Camera stream. Make sure it needs a password.',
  ),
  1883: PortInfo(
    'MQTT',
    Risk.medium,
    'IoT messaging without TLS. Require authentication.',
  ),
  3306: PortInfo(
    'MySQL',
    Risk.high,
    'Database exposed to the network. Restrict access.',
  ),
  3389: PortInfo(
    'RDP',
    Risk.high,
    'Require NLA and strong passwords, or disable it.',
  ),
  5555: PortInfo(
    'ADB',
    Risk.high,
    'Android debugging over network. Turn it off.',
  ),
  5900: PortInfo(
    'VNC',
    Risk.high,
    'Remote desktop, often weakly protected. Disable or tunnel.',
  ),
  8080: PortInfo(
    'HTTP-alt',
    Risk.medium,
    'Often an admin page. Check its login.',
  ),
  8443: PortInfo(
    'HTTPS-alt',
    Risk.info,
    'Often an admin page. Check its login.',
  ),
  62078: PortInfo('iOS sync', Risk.info, 'Normal on iPhones and iPads.'),
};

class Host {
  Host(this.ip, this.openPorts, {this.name});
  final String ip;
  final String? name;

  // Filled in by the deeper checks.
  Map<int, String> banners = const {};
  List<String> findings = const [];
  List<String> services = const [];
  final List<int> openPorts;

  Risk get risk => riskOf(openPorts);
}

Risk riskOf(Iterable<int> open) => open.fold(Risk.info, (worst, port) {
  final r = ports[port]?.risk ?? Risk.info;
  return r.index > worst.index ? r : worst;
});

bool isPrivateIPv4(String ip) {
  final p = ip.split('.').map(int.tryParse).toList();
  if (p.length != 4 || p.contains(null)) return false;
  return p[0] == 10 ||
      (p[0] == 172 && p[1]! >= 16 && p[1]! <= 31) ||
      (p[0] == 192 && p[1] == 168);
}

/// This phone's Wi-Fi or Ethernet address. Mobile data and VPN are skipped,
/// so the app never scans a carrier or remote network.
Future<String?> localIp() async {
  final interfaces = await NetworkInterface.list(
    type: InternetAddressType.IPv4,
  );
  for (final i in interfaces) {
    if (!i.name.startsWith('wlan') && !i.name.startsWith('eth')) continue;
    for (final a in i.addresses) {
      if (isPrivateIPv4(a.address)) return a.address;
    }
  }
  return null;
}

/// The first three octets of [ip], which name its /24 network.
String prefixOf(String ip) => ip.substring(0, ip.lastIndexOf('.'));

/// Reads `192.168.2`, `192.168.2.7` or `192.168.2.0/24` as the prefix
/// `192.168.2`. Null if it is not a private /24.
String? parseSubnet(String input) {
  var text = input.trim();
  if (text.endsWith('/24')) text = text.substring(0, text.length - 3);
  if (text.split('.').length == 3) text = '$text.0';
  final octets = text.split('.').map(int.tryParse).toList();
  if (octets.any((o) => o == null || o < 0 || o > 255)) return null;
  return isPrivateIPv4(text) ? prefixOf(octets.join('.')) : null;
}

/// All host addresses in the /24 around [ip].
List<String> subnetHosts(String ip) {
  final prefix = ip.substring(0, ip.lastIndexOf('.'));
  return [for (var i = 1; i < 255; i++) '$prefix.$i'];
}

enum _State { open, closed, silent }

Future<_State> _probe(String ip, int port, Duration timeout) async {
  try {
    final socket = await Socket.connect(ip, port, timeout: timeout);
    socket.destroy();
    return _State.open;
  } on SocketException catch (e) {
    // Connection refused (111 Linux/Android, 61 macOS): the host is there.
    final code = e.osError?.errorCode;
    return code == 111 || code == 61 ? _State.closed : _State.silent;
  }
}

/// Reverse DNS name, if the network's DNS server knows one.
Future<String?> _nameOf(String ip) async {
  try {
    final found = await InternetAddress(ip)
        .reverse()
        .timeout(const Duration(seconds: 2));
    return found.host == ip ? null : found.host;
  } on SocketException {
    return null;
  } on TimeoutException {
    return null;
  }
}

Future<bool> _ping(String ip) async {
  try {
    final result = await Process.run('ping', ['-c', '1', '-W', '1', ip]);
    return result.exitCode == 0;
  } on ProcessException {
    return false;
  }
}

/// Returns the host if it answers a ping or any port, otherwise null.
Future<Host?> scanHost(
  String ip, {
  Iterable<int>? portList,
  Duration timeout = const Duration(milliseconds: 800),
  bool usePing = true,
}) async {
  final list = (portList ?? ports.keys).toList();
  final ping = usePing ? _ping(ip) : Future.value(false);
  final states = await Future.wait(list.map((p) => _probe(ip, p, timeout)));
  final pinged = await ping;
  if (!pinged && states.every((s) => s == _State.silent)) return null;
  return Host(ip, [
    for (var i = 0; i < list.length; i++)
      if (states[i] == _State.open) list[i],
  ], name: await _nameOf(ip));
}

/// Addresses where routers usually sit, used to look for other subnets.
final gatewayCandidates = <String>[
  for (var i = 0; i < 256; i++) ...['192.168.$i.1', '192.168.$i.254'],
  for (var i = 0; i <= 20; i++) '10.0.$i.1',
  '10.1.1.1',
  '10.10.10.1',
  for (var i = 16; i <= 31; i++) '172.$i.0.1',
];

/// Checks one possible gateway by ping and the ports routers tend to have.
Future<Host?> probeGateway(String ip) => scanHost(ip, portList: [53, 80, 443]);

/// Scans [ips] a few at a time. Emits one event per address, null if silent.
Stream<Host?> scanNetwork(
  List<String> ips, {
  int batch = 16,
  Future<Host?> Function(String) probe = scanHost,
}) async* {
  for (var i = 0; i < ips.length; i += batch) {
    final results = await Future.wait(ips.skip(i).take(batch).map(probe));
    for (final host in results) {
      yield host;
    }
  }
}

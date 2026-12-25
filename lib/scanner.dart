import 'dart:async';
import 'dart:io';

import 'linux_net.dart';
import 'subnet.dart';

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

/// Ports only a deep scan looks for.
const deepPorts = <int, PortInfo>{
  110: PortInfo(
    'POP3',
    Risk.medium,
    'Mail login that may be unencrypted. Require TLS.',
  ),
  111: PortInfo('RPC', Risk.info, 'Used by NFS. Disable it if unused.'),
  135: PortInfo(
    'Windows RPC',
    Risk.info,
    'Normal on Windows. Keep it behind the firewall.',
  ),
  143: PortInfo(
    'IMAP',
    Risk.medium,
    'Mail login that may be unencrypted. Require TLS.',
  ),
  389: PortInfo('LDAP', Risk.medium, 'Directory without TLS. Restrict access.'),
  512: PortInfo(
    'rexec',
    Risk.high,
    'Old unencrypted remote access. Disable it.',
  ),
  513: PortInfo(
    'rlogin',
    Risk.high,
    'Old unencrypted remote access. Disable it.',
  ),
  514: PortInfo('rsh', Risk.high, 'Old unencrypted remote access. Disable it.'),
  515: PortInfo('LPD', Risk.info, 'Printing. Disable it if unused.'),
  548: PortInfo('AFP', Risk.info, 'Apple file sharing. Disable it if unused.'),
  631: PortInfo(
    'IPP',
    Risk.info,
    'Printing. Keep the printer firmware updated.',
  ),
  873: PortInfo('rsync', Risk.medium, 'File sync. Require authentication.'),
  1433: PortInfo(
    'MSSQL',
    Risk.high,
    'Database exposed to the network. Restrict access.',
  ),
  2049: PortInfo(
    'NFS',
    Risk.high,
    'File shares. Limit which hosts can mount them.',
  ),
  2323: PortInfo(
    'Telnet-alt',
    Risk.high,
    'Unencrypted remote login. Disable it.',
  ),
  2375: PortInfo(
    'Docker',
    Risk.high,
    'Unprotected Docker control. Close it at once.',
  ),
  5000: PortInfo(
    'HTTP-alt',
    Risk.info,
    'Often an app or admin page. Check its login.',
  ),
  5432: PortInfo(
    'PostgreSQL',
    Risk.high,
    'Database exposed to the network. Restrict access.',
  ),
  5901: PortInfo(
    'VNC',
    Risk.high,
    'Remote desktop, often weakly protected. Disable or tunnel.',
  ),
  5985: PortInfo(
    'WinRM',
    Risk.medium,
    'Windows remote management. Restrict access.',
  ),
  6379: PortInfo(
    'Redis',
    Risk.high,
    'Database often left without a password. Restrict it.',
  ),
  7547: PortInfo(
    'TR-069',
    Risk.medium,
    'Provider remote management. Ask your provider.',
  ),
  8000: PortInfo(
    'HTTP-alt',
    Risk.medium,
    'Often an admin page. Check its login.',
  ),
  8081: PortInfo(
    'HTTP-alt',
    Risk.medium,
    'Often an admin page. Check its login.',
  ),
  8888: PortInfo(
    'HTTP-alt',
    Risk.medium,
    'Often an admin page. Check its login.',
  ),
  9100: PortInfo(
    'Raw printing',
    Risk.info,
    'Anyone on the network can print. Restrict if needed.',
  ),
  9200: PortInfo(
    'Elasticsearch',
    Risk.high,
    'Database exposed to the network. Restrict access.',
  ),
  10000: PortInfo(
    'Webmin',
    Risk.medium,
    'Server admin page. Update it and limit access.',
  ),
  11211: PortInfo(
    'Memcached',
    Risk.high,
    'Cache without a password. Restrict access.',
  ),
  27017: PortInfo(
    'MongoDB',
    Risk.high,
    'Database exposed to the network. Restrict access.',
  ),
  32400: PortInfo('Plex', Risk.info, 'Media server. Keep it updated.'),
};

PortInfo? portInfo(int port) => ports[port] ?? deepPorts[port];

/// Everything a deep scan tries: the first 1024 ports and the named ones.
final deepTargets = <int>{
  for (var p = 1; p <= 1024; p++) p,
  ...ports.keys,
  ...deepPorts.keys,
}.toList()..sort();

/// Checks many ports of one host, a few at a time. `answered` is false while
/// nothing has replied, open or refused.
Stream<({double progress, List<int> open, bool answered})> deepScan(
  String ip, {
  List<int>? targets,
  int batch = 64,
  Duration timeout = const Duration(milliseconds: 800),
}) async* {
  final list = targets ?? deepTargets;
  final open = <int>[];
  var answered = false;
  for (var i = 0; i < list.length; i += batch) {
    final part = list.skip(i).take(batch).toList();
    final states = await Future.wait(part.map((p) => _probe(ip, p, timeout)));
    for (var j = 0; j < part.length; j++) {
      if (states[j] == _State.open) open.add(part[j]);
      if (states[j] != _State.silent) answered = true;
    }
    yield (
      progress: (i + part.length) / list.length,
      open: [...open],
      answered: answered,
    );
  }
}

/// Ports that accept a connection at addresses no device can have, so
/// something on the way, such as a firewall, is answering for them.
Future<Set<int>> interceptedPorts(
  List<String> decoys,
  Iterable<int> targets, {
  Future<bool> Function(String ip, int port)? open,
}) async {
  final connects =
      open ??
      (ip, port) async =>
          await _probe(ip, port, const Duration(milliseconds: 800)) ==
          _State.open;
  final list = targets.toList();
  final found = <int>{};
  for (var i = 0; i < list.length; i += 64) {
    await Future.wait([
      for (final port in list.skip(i).take(64))
        () async {
          // All of them, so one odd address cannot hide a port.
          final answers = await Future.wait([
            for (final ip in decoys) connects(ip, port),
          ]);
          if (answers.every((a) => a)) found.add(port);
        }(),
    ]);
  }
  return found;
}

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
  final r = portInfo(port)?.risk ?? Risk.info;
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
  final linux = Platform.isLinux;
  // On Linux, try the card the default route uses first.
  final preferred = linux ? await defaultInterface() : null;
  if (preferred != null) {
    interfaces.sort(
      (a, b) => (b.name == preferred ? 1 : 0) - (a.name == preferred ? 1 : 0),
    );
  }
  for (final i in interfaces) {
    final lan = linux
        ? isLanInterface(i.name)
        : i.name.startsWith('wlan') || i.name.startsWith('eth');
    if (!lan) continue;
    for (final a in i.addresses) {
      if (isPrivateIPv4(a.address)) return a.address;
    }
  }
  return null;
}

/// The first three octets of [ip], which name its /24 network.
String prefixOf(String ip) => ip.substring(0, ip.lastIndexOf('.'));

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
Future<Host?> probeGateway(String ip) async {
  const tried = [53, 80, 443];
  final host = await scanHost(ip, portList: tried);
  if (host == null) return null;
  // A firewall can make every gateway seem to answer.
  final ignored = await interceptedPorts(decoysOf(prefixOf(ip)), tried);
  if (ignored.isEmpty) return host;
  return scanHost(ip, portList: tried.where((p) => !ignored.contains(p)));
}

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

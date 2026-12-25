import 'dart:io';

/// One line of Linux's routing table (`/proc/net/route`), as plain numbers.
typedef RouteEntry = ({
  String iface,
  int destination,
  int gateway,
  int mask,
  int flags,
  int metric,
});

const _flagUp = 0x1;
const _flagGateway = 0x2;

/// The kernel prints each address as one hex number in the machine's byte
/// order, so on little-endian machines 192.168.1.1 reads `0101A8C0`.
int _hexAddress(String hex) {
  final raw = int.parse(hex, radix: 16);
  return ((raw & 0xff) << 24) |
      (((raw >> 8) & 0xff) << 16) |
      (((raw >> 16) & 0xff) << 8) |
      ((raw >> 24) & 0xff);
}

String addressText(int address) =>
    '${(address >> 24) & 0xff}.${(address >> 16) & 0xff}.'
    '${(address >> 8) & 0xff}.${address & 0xff}';

int? addressNumber(String text) {
  final p = text.split('.').map(int.tryParse).toList();
  if (p.length != 4 || p.any((o) => o == null || o < 0 || o > 255)) return null;
  return (p[0]! << 24) | (p[1]! << 16) | (p[2]! << 8) | p[3]!;
}

/// Reads the text of `/proc/net/route`. Lines that do not parse are skipped.
List<RouteEntry> parseRoutes(String text) {
  final routes = <RouteEntry>[];
  for (final line in text.split('\n').skip(1)) {
    final f = line.trim().split(RegExp(r'\s+'));
    if (f.length < 8) continue;
    try {
      routes.add((
        iface: f[0],
        destination: _hexAddress(f[1]),
        gateway: _hexAddress(f[2]),
        flags: int.parse(f[3], radix: 16),
        metric: int.parse(f[6]),
        mask: _hexAddress(f[7]),
      ));
    } on FormatException {
      continue;
    }
  }
  return routes;
}

/// The route to the rest of the world: the lowest metric among the default
/// routes that are up and go through a gateway.
RouteEntry? defaultRoute(List<RouteEntry> routes) {
  RouteEntry? best;
  for (final r in routes) {
    if (r.destination != 0 || r.mask != 0) continue;
    if (r.flags & _flagUp == 0 || r.flags & _flagGateway == 0) continue;
    if (best == null || r.metric < best.metric) best = r;
  }
  return best;
}

/// The size of the network [ip] sits on, such as 24. When several routes
/// cover it, the most specific one wins.
int? prefixFor(List<RouteEntry> routes, String ip) {
  final address = addressNumber(ip);
  if (address == null) return null;
  int? best;
  for (final r in routes) {
    if (r.gateway != 0 || r.mask == 0) continue;
    if (address & r.mask != r.destination) continue;
    final bits = r.mask.toRadixString(2).replaceAll('0', '').length;
    if (best == null || bits > best) best = bits;
  }
  return best;
}

/// Name servers listed in a resolv.conf file.
List<String> parseNameservers(String text) {
  final found = <String>[];
  for (final line in text.split('\n')) {
    final f = line.trim().split(RegExp(r'\s+'));
    if (f.length >= 2 && f[0] == 'nameserver' && addressNumber(f[1]) != null) {
      if (!found.contains(f[1])) found.add(f[1]);
    }
  }
  return found;
}

/// Linux names network cards after where they sit: `wlp3s0` for Wi-Fi,
/// `enp5s0` or `eno1` for Ethernet. Virtual ones (docker0, veth..., tun0,
/// tailscale0, virbr0) are left out so the app never scans a container or VPN.
bool isLanInterface(String name) =>
    name.startsWith('wl') || name.startsWith('en') || name.startsWith('eth');

Future<List<RouteEntry>> _routes() async {
  try {
    return parseRoutes(await File('/proc/net/route').readAsString());
  } on FileSystemException {
    return const [];
  }
}

/// The interface the default route leaves through, if there is one.
Future<String?> defaultInterface() async =>
    defaultRoute(await _routes())?.iface;

/// The size of the network this PC's address [ip] is on.
Future<int?> linuxPrefix(String ip) async => prefixFor(await _routes(), ip);

/// The default gateway and DNS servers this PC is using.
Future<({String gateway, List<String> dns})?> linuxRoute() async {
  final route = defaultRoute(await _routes());
  if (route == null) return null;
  var dns = <String>[];
  // systemd-resolved points resolv.conf at a local stub (127.0.0.53). The
  // real servers are in its own file.
  for (final path in const [
    '/run/systemd/resolve/resolv.conf',
    '/etc/resolv.conf',
  ]) {
    try {
      dns = parseNameservers(await File(path).readAsString())
          .where((s) => !s.startsWith('127.'))
          .toList();
    } on FileSystemException {
      continue;
    }
    if (dns.isNotEmpty) break;
  }
  return (gateway: addressText(route.gateway), dns: dns..sort());
}

import 'discovery.dart';
import 'inventory.dart';
import 'netinfo.dart';
import 'probes.dart';
import 'report.dart';
import 'scanner.dart';
import 'subnet.dart';

/// Port scan, then a closer look at whatever answered.
Future<Host?> probeDevice(
  String ip,
  Set<String>? announced, [
  List<int> watched = const [],
]) async {
  var host = await scanHost(ip, portList: {...ports.keys, ...watched});
  // A device can ignore every probe and still announce itself.
  if (host == null && announced != null) host = Host(ip, []);
  if (host == null) return null;
  final seen = await inspect(ip, host.openPorts);
  return host
    ..banners = seen.banners
    ..findings = seen.findings
    ..services = ([...?announced]..sort());
}

/// The router's open ports, banners and certificates, as one line of text.
Future<String?> routerPrint(String gateway) async {
  final host = await scanHost(gateway);
  if (host == null) return null;
  final seen = await inspect(gateway, host.openPorts);
  final certificates = [
    for (final port in host.openPorts)
      if (port == 443 || port == 8443) await certificateOf(gateway, port),
  ];
  return [
    host.openPorts.join(','),
    for (final port in host.openPorts) seen.banners[port] ?? '',
    ...certificates,
  ].join('|');
}

/// The saved network, among those the user chose, that the phone is on now.
Future<String?> matchNetwork(
  Inventory inventory,
  String ip,
  Route route,
  Future<String?> Function(String) print,
) async {
  final candidates = [
    for (final key in inventory.autoKeys)
      if (inSubnet(ip, splitKey(key).$2) &&
          inventory.network(key).gateway == route.gateway &&
          inventory.network(key).dns.join(',') == route.dns.join(','))
        key,
  ];
  // Only now is the router touched at all.
  if (candidates.isEmpty) return null;
  final router = await print(route.gateway);
  if (router == null) return null;
  for (final key in candidates) {
    if (inventory.network(key).router == router) return key;
  }
  return null;
}

/// Scans the current network if the user asked for that. Returns what to
/// notify, or null if nothing changed or the network is not one of theirs.
Future<({String title, String text})?> autoScan(
  Inventory inventory, {
  Future<String?> Function() findIp = localIp,
  Future<Route?> Function() findRoute = currentRoute,
  Future<String?> Function(String) print = routerPrint,
  Stream<Host?> Function(String subnet)? scan,
}) async {
  final ip = await findIp();
  final route = ip == null ? null : await findRoute();
  if (ip == null || route == null) return null;
  final key = await matchNetwork(inventory, ip, route, print);
  if (key == null) return null;
  final subnet = splitKey(key).$2;

  final Stream<Host?> hosts;
  if (scan != null) {
    hosts = scan(subnet);
  } else {
    final announced = await discover();
    hosts = scanNetwork(
      hostsOf(subnet),
      probe: (ip) => probeDevice(
        ip,
        announced[ip],
        inventory.network(key).devices[ip]?.watched ?? const [],
      ),
    );
  }

  final started = DateTime.now();
  final net = inventory.network(key)..lastScan = started;
  final found = <String>[];
  await for (final host in hosts) {
    if (host == null) continue;
    final change = inventory.record(key, host, started, isSelf: host.ip == ip);
    final name = net.devices[host.ip]?.label ?? host.ip;
    if (change.device) found.add('New device $name');
    if (change.opened.isNotEmpty) {
      found.add('$name opened ${change.opened.join(', ')}');
    }
  }
  net.addScore(started, securityScore(net));
  await inventory.save();
  if (found.isEmpty) return null;
  return (
    title: 'Changes on ${splitKey(key).$1} ${cidrOf(subnet)}'.replaceAll(
      '  ',
      ' ',
    ),
    text: found.join('\n'),
  );
}

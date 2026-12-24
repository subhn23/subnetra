import 'dart:convert';
import 'dart:io';

import 'scanner.dart';

/// A device remembered from earlier scans.
class Device {
  Device({
    required this.ip,
    required this.openPorts,
    required this.firstSeen,
    required this.lastSeen,
    this.name,
    this.trusted = false,
    this.label,
    this.newPorts = const [],
    this.banners = const {},
    this.findings = const [],
    this.services = const [],
  });

  factory Device.fromJson(Map<String, dynamic> j) => Device(
    ip: j['ip'] as String,
    name: j['name'] as String?,
    openPorts: (j['ports'] as List).cast<int>(),
    firstSeen: DateTime.parse(j['firstSeen'] as String),
    lastSeen: DateTime.parse(j['lastSeen'] as String),
    trusted: j['trusted'] as bool,
    label: j['label'] as String?,
    newPorts: (j['newPorts'] as List? ?? []).cast<int>(),
    banners: {
      for (final e in (j['banners'] as Map? ?? {}).entries)
        int.parse(e.key as String): e.value as String,
    },
    findings: (j['findings'] as List? ?? []).cast<String>(),
    services: (j['services'] as List? ?? []).cast<String>(),
  );

  final String ip;
  String? name;
  List<int> openPorts;
  final DateTime firstSeen;
  DateTime lastSeen;
  bool trusted;

  /// The user's own name for the device.
  String? label;

  /// Ports that opened since an earlier scan and are not yet reviewed.
  List<int> newPorts;

  /// What each port says it runs.
  Map<int, String> banners;

  /// Certificate and TLS problems.
  List<String> findings;

  /// What the device announces through mDNS and UPnP.
  List<String> services;

  Map<String, dynamic> toJson() => {
    'ip': ip,
    'name': name,
    'ports': openPorts,
    'firstSeen': firstSeen.toIso8601String(),
    'lastSeen': lastSeen.toIso8601String(),
    'trusted': trusted,
    'label': label,
    'newPorts': newPorts,
    'banners': {for (final e in banners.entries) '${e.key}': e.value},
    'findings': findings,
    'services': services,
  };
}

class Network {
  Network({
    this.baselined = false,
    this.lastScan,
    this.gateway,
    this.dns = const [],
    Map<String, Device>? devices,
  }) : devices = devices ?? {};

  /// Gateway and DNS servers last seen while on this subnet.
  String? gateway;
  List<String> dns;

  /// True once one full scan has finished. Alerts start after that.
  bool baselined;
  DateTime? lastScan;
  final Map<String, Device> devices;

  /// Devices in address order.
  List<Device> get sorted =>
      devices.values.toList()..sort((a, b) => _last(a).compareTo(_last(b)));

  static int _last(Device d) => int.parse(d.ip.split('.').last);
}

/// Scan results per /24 subnet, kept in one JSON file on the phone.
class Inventory {
  Inventory._(this._file, this._networks);

  final File _file;
  final Map<String, Network> _networks;

  static Future<Inventory> load(File file) async {
    final networks = <String, Network>{};
    if (file.existsSync()) {
      try {
        final json = jsonDecode(await file.readAsString()) as Map;
        for (final MapEntry(:key, :value) in json.entries) {
          final last = value['lastScan'] as String?;
          networks[key as String] = Network(
            baselined: value['baselined'] as bool,
            lastScan: last == null ? null : DateTime.parse(last),
            gateway: value['gateway'] as String?,
            dns: (value['dns'] as List? ?? []).cast<String>(),
            devices: {
              for (final d in value['devices'] as List)
                d['ip'] as String: Device.fromJson(d as Map<String, dynamic>),
            },
          );
        }
      } catch (_) {
        // Keep the unreadable file for inspection and start afresh.
        networks.clear();
        await file.rename('${file.path}.bad');
      }
    }
    return Inventory._(file, networks);
  }

  Network network(String subnet) => _networks.putIfAbsent(subnet, Network.new);

  /// Saves [host] and reports what deserves an alert. `device` is true if it is
  /// unknown, or a trusted address now answers with a different name. `opened`
  /// lists ports a known device did not have open last time.
  ({bool device, List<int> opened}) record(
    String subnet,
    Host host,
    DateTime at, {
    bool isSelf = false,
  }) {
    final net = network(subnet);
    final known = net.devices[host.ip];
    if (known == null) {
      net.devices[host.ip] = Device(
        ip: host.ip,
        name: host.name,
        openPorts: host.openPorts,
        firstSeen: at,
        lastSeen: at,
        trusted: isSelf,
        banners: host.banners,
        findings: host.findings,
        services: host.services,
      );
      return (device: net.baselined && !isSelf, opened: const <int>[]);
    }
    final opened = net.baselined
        ? host.openPorts.where((p) => !known.openPorts.contains(p)).toList()
        : <int>[];
    final renamed =
        known.name != null && host.name != null && known.name != host.name;
    final alert = renamed && known.trusted && !isSelf;
    if (alert) known.trusted = false;
    known
      ..name = host.name ?? known.name
      ..openPorts = host.openPorts
      ..banners = host.banners
      ..findings = host.findings
      ..services = host.services
      // Unreviewed ports stay flagged for as long as they stay open.
      ..newPorts = host.openPorts
          .where((p) => opened.contains(p) || known.newPorts.contains(p))
          .toList()
      ..lastSeen = at;
    return (device: alert, opened: opened);
  }

  /// Remembers the gateway and DNS servers of the phone's own subnet and
  /// describes what changed since last time.
  List<String> watch(String subnet, String gateway, List<String> dns) {
    final net = network(subnet);
    final before = net.gateway;
    final changes = [
      if (before != null && before != gateway)
        'Gateway changed from $before to $gateway.',
      if (before != null && net.dns.join(', ') != dns.join(', '))
        'DNS changed from ${net.dns.join(', ')} to ${dns.join(', ')}.',
    ];
    net
      ..gateway = gateway
      ..dns = dns;
    return changes;
  }

  void forget(String subnet, String ip) => network(subnet).devices.remove(ip);

  Future<void> _writing = Future.value();

  /// Writes one at a time, replacing the file in a single step.
  Future<void> save() => _writing = _writing.catchError((_) {}).then((_) async {
    final json = jsonEncode({
      for (final MapEntry(:key, :value) in _networks.entries)
        key: {
          'baselined': value.baselined,
          'lastScan': value.lastScan?.toIso8601String(),
          'gateway': value.gateway,
          'dns': value.dns,
          'devices': [for (final d in value.devices.values) d.toJson()],
        },
    });
    final temp = File('${_file.path}.tmp');
    await temp.writeAsString(json, flush: true);
    await temp.rename(_file.path);
  });
}

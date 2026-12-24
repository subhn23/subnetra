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

  Map<String, dynamic> toJson() => {
    'ip': ip,
    'name': name,
    'ports': openPorts,
    'firstSeen': firstSeen.toIso8601String(),
    'lastSeen': lastSeen.toIso8601String(),
    'trusted': trusted,
    'label': label,
    'newPorts': newPorts,
  };
}

class Network {
  Network({this.baselined = false, this.lastScan, Map<String, Device>? devices})
    : devices = devices ?? {};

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
      // Unreviewed ports stay flagged for as long as they stay open.
      ..newPorts = host.openPorts
          .where((p) => opened.contains(p) || known.newPorts.contains(p))
          .toList()
      ..lastSeen = at;
    return (device: alert, opened: opened);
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
          'devices': [for (final d in value.devices.values) d.toJson()],
        },
    });
    final temp = File('${_file.path}.tmp');
    await temp.writeAsString(json, flush: true);
    await temp.rename(_file.path);
  });
}

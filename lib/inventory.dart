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
    this.flagged = false,
    this.accepted = const [],
    this.watched = const [],
    this.missed = const [],
    this.kind,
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
    flagged: j['flagged'] as bool? ?? false,
    accepted: (j['accepted'] as List? ?? []).cast<int>(),
    watched: (j['watched'] as List? ?? []).cast<int>(),
    missed: (j['missed'] as List? ?? []).cast<int>(),
    kind: j['kind'] as String?,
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

  /// Raised an alert and has not been trusted since.
  bool flagged;

  /// Ports the user expects to be open here, so they no longer count as risk.
  List<int> accepted;

  /// Ports a deep scan found, which normal scans then check on this device too.
  List<int> watched;

  /// Ports the last scan did not find, still listed until one more misses them.
  List<int> missed;

  /// The device type the user chose, if the guess was wrong.
  String? kind;

  /// Open ports that still count as risk.
  List<int> get riskPorts => [
    for (final port in openPorts)
      if (!accepted.contains(port)) port,
  ];

  Risk get risk => riskOf(riskPorts);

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
    'flagged': flagged,
    'accepted': accepted,
    'watched': watched,
    'missed': missed,
    'kind': kind,
  };
}

class Network {
  Network({
    this.baselined = false,
    this.lastScan,
    this.gateway,
    this.dns = const [],
    this.bssids = const [],
    this.auto = false,
    this.router,
    this.ssid,
    this.security,
    Map<String, Device>? devices,
    List<Event>? events,
    List<Score>? scores,
  }) : devices = devices ?? {},
       events = events ?? [],
       scores = scores ?? [];

  /// What changed, oldest first.
  final List<Event> events;

  /// The security score after each full scan.
  final List<Score> scores;

  void log(DateTime at, String text) {
    events.add((at: at, text: text));
    if (events.length > 200) events.removeAt(0);
  }

  void addScore(DateTime at, int score) {
    scores.add((at: at, score: score));
    if (scores.length > 30) scores.removeAt(0);
  }

  /// Gateway and DNS servers last seen while on this subnet.
  String? gateway;
  List<String> dns;

  /// Wi-Fi access points this network was scanned from, to recognise it again.
  List<String> bssids;

  /// The user asked for scheduled scans of this network.
  bool auto;

  /// What the router looked like at the last scan, to tell networks apart.
  String? router;

  /// The Wi-Fi name and security level last scanned, to spot impostors.
  String? ssid;
  int? security;

  /// False for a network that was only looked at.
  bool get isSaved => lastScan != null || gateway != null || devices.isNotEmpty;

  /// True once one full scan has finished. Alerts start after that.
  bool baselined;
  DateTime? lastScan;
  final Map<String, Device> devices;

  int countAt(Risk risk) => devices.values.where((d) => d.risk == risk).length;

  /// The ports a scan of this network connects to.
  Set<int> get portsToTry => {
    ...ports.keys,
    for (final d in devices.values) ...d.watched,
  };

  /// Devices in address order.
  List<Device> get sorted =>
      devices.values.toList()..sort((a, b) => _number(a).compareTo(_number(b)));

  static int _number(Device d) =>
      d.ip.split('.').fold(0, (sum, octet) => sum * 256 + int.parse(octet));
}

typedef Event = ({DateTime at, String text});
typedef Score = ({DateTime at, int score});

/// A named network keeps its own list, so two places that use the same subnet
/// stay apart. Unnamed scans are kept under the subnet alone.
String networkKey(String name, String subnet) {
  final clean = name.replaceAll('|', ' ').trim();
  return clean.isEmpty ? subnet : '$clean|$subnet';
}

/// The name and subnet in a [networkKey].
(String, String) splitKey(String key) {
  final at = key.lastIndexOf('|');
  return at < 0 ? ('', key) : (key.substring(0, at), key.substring(at + 1));
}

/// Scan results per network, kept in one JSON file on the phone.
class Inventory {
  Inventory._(this._file, this._networks);

  final File _file;
  final Map<String, Network> _networks;

  DateTime? _stamp;

  DateTime? get _onDisk => _file.existsSync() ? _file.lastModifiedSync() : null;

  /// True if something else, such as a scheduled scan, has written the file.
  bool get isStale => _onDisk != _stamp;

  Future<Inventory> reload() => load(_file);

  /// Names of the networks with scheduled scans switched on.
  List<String> get autoKeys => [
    for (final MapEntry(:key, :value) in _networks.entries)
      if (value.auto) key,
  ];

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
            bssids: (value['bssids'] as List? ?? []).cast<String>(),
            auto: value['auto'] as bool? ?? false,
            router: value['router'] as String?,
            ssid: value['ssid'] as String?,
            security: value['security'] as int?,
            events: [
              for (final e in value['events'] as List? ?? [])
                (
                  at: DateTime.parse(e['at'] as String),
                  text: e['text'] as String,
                ),
            ],
            scores: [
              for (final e in value['scores'] as List? ?? [])
                (
                  at: DateTime.parse(e['at'] as String),
                  score: e['score'] as int,
                ),
            ],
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
    return Inventory._(file, networks)
      .._stamp = (file.existsSync() ? file.lastModifiedSync() : null);
  }

  Network network(String key) => _networks.putIfAbsent(key, Network.new);

  bool isSaved(String key) => _networks[key]?.isSaved ?? false;

  /// Names the user has given to scanned networks.
  List<String> get names => {
    for (final MapEntry(:key, :value) in _networks.entries)
      if (value.isSaved && splitKey(key).$1.isNotEmpty) splitKey(key).$1,
  }.toList()..sort();

  /// Saved subnets, each with the names it was scanned under. The unnamed list
  /// has an empty name.
  Map<String, List<String>> get subnets {
    final found = <String, List<String>>{};
    for (final MapEntry(:key, :value) in _networks.entries) {
      if (!value.isSaved) continue;
      final (name, subnet) = splitKey(key);
      (found[subnet] ??= []).add(name);
    }
    return found;
  }

  /// Gives the unnamed list of a subnet its name, unless that name has one.
  void adopt(String subnet, String key) {
    if (key == subnet || isSaved(key) || !isSaved(subnet)) return;
    _networks[key] = _networks.remove(subnet)!;
  }

  List<Network> withSsid(String ssid) => [
    for (final net in _networks.values)
      if (net.ssid == ssid) net,
  ];

  /// Accepts an access point the user says is genuine.
  void trustWifi(String ssid, String bssid, int? security) {
    final known = withSsid(ssid);
    if (known.isEmpty) return;
    for (final net in known) {
      net.security = security ?? net.security;
    }
    known.first.bssids = [...known.first.bssids, bssid];
  }

  /// The lists a name stands for: every subnet scanned under it, or just the
  /// one unnamed list.
  List<String> _keysOf(String name, String subnet) => name.isEmpty
      ? [if (_networks.containsKey(subnet)) subnet]
      : [
          for (final key in _networks.keys)
            if (splitKey(key).$1 == name) key,
        ];

  /// How many devices [delete] would remove.
  int countOf(String name, String subnet) => _keysOf(
    name,
    subnet,
  ).fold(0, (sum, key) => sum + _networks[key]!.devices.length);

  /// Renames a network. False, changing nothing, if the new name is empty or
  /// already has a list for one of the same subnets.
  bool rename(String from, String to, String subnet) {
    final moves = {
      for (final key in _keysOf(from, subnet))
        key: networkKey(to, splitKey(key).$2),
    };
    if (moves.isEmpty ||
        moves.entries.any(
          (m) => splitKey(m.value).$1.isEmpty || isSaved(m.value),
        )) {
      return false;
    }
    for (final MapEntry(:key, :value) in moves.entries) {
      _networks[value] = _networks.remove(key)!;
    }
    return true;
  }

  void delete(String name, String subnet) =>
      _keysOf(name, subnet).forEach(_networks.remove);

  /// The network last scanned from this access point.
  String? keyForBssid(String bssid) {
    final matches =
        _networks.entries.where((e) => e.value.bssids.contains(bssid)).toList()
          ..sort(
            (a, b) => (b.value.lastScan ?? DateTime(0)).compareTo(
              a.value.lastScan ?? DateTime(0),
            ),
          );
    return matches.isEmpty ? null : matches.first.key;
  }

  /// An access point belongs to one network: the last one it was scanned as.
  void remember(String key, String bssid) {
    for (final net in _networks.values) {
      net.bssids = net.bssids.where((b) => b != bssid).toList();
    }
    final net = network(key);
    net.bssids = [...net.bssids, bssid];
  }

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
      final alert = net.baselined && !isSelf;
      net.devices[host.ip] = Device(
        flagged: alert,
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
      if (alert) net.log(at, 'New device ${host.ip}');
      return (device: alert, opened: const <int>[]);
    }
    final opened = net.baselined
        ? host.openPorts.where((p) => !known.openPorts.contains(p)).toList()
        : <int>[];
    final renamed =
        known.name != null && host.name != null && known.name != host.name;
    final alert = renamed && known.trusted && !isSelf;
    if (alert) {
      known
        ..trusted = false
        ..flagged = true;
    }
    final who = known.label ?? host.ip;
    if (alert) net.log(at, '$who answers with a new name');
    if (opened.isNotEmpty) net.log(at, '$who opened ${opened.join(', ')}');
    // One miss can be a slow reply, so a port closes only on the second. That
    // also stops it being reported as new when it answers again.
    final kept = net.baselined && !renamed
        ? [
            for (final p in known.openPorts)
              if (!host.openPorts.contains(p) && !known.missed.contains(p)) p,
          ]
        : <int>[];
    final open = kept.isEmpty
        ? host.openPorts
        : ([...host.openPorts, ...kept]..sort());
    final closed = net.baselined
        ? known.openPorts.where((p) => !open.contains(p)).toList()
        : <int>[];
    if (closed.isNotEmpty) net.log(at, '$who closed ${closed.join(', ')}');
    // It may be a different device now, so nothing stays accepted.
    if (renamed) {
      known
        ..accepted = []
        ..kind = null;
    }
    known
      ..name = host.name ?? known.name
      ..openPorts = open
      ..missed = kept
      ..banners = {for (final p in kept) p: ?known.banners[p], ...host.banners}
      ..findings = host.findings
      ..services = host.services
      // Unreviewed ports stay flagged for as long as they stay open.
      ..newPorts = open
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
    for (final change in changes) {
      net.log(DateTime.now(), change);
    }
    net
      ..gateway = gateway
      ..dns = dns;
    return changes;
  }

  /// After a full scan: a device that got a new address keeps what the user
  /// said about it. It is matched by hostname, only when the old address has
  /// gone quiet, the name is not shared and no port is open that was not before.
  List<({String from, String to, String name})> relocate(
    String key,
    DateTime scan,
  ) {
    final net = network(key);
    final moved = <({String from, String to, String name})>[];
    if (!net.baselined) return moved;
    final fresh = [
      for (final d in net.devices.values)
        if (d.firstSeen == scan && d.name != null) d,
    ];
    for (final d in fresh) {
      final same = [
        for (final other in net.devices.values)
          if (other.name == d.name && other.ip != d.ip) other,
      ];
      if (same.length != 1) continue;
      final old = same.single;
      if (old.lastSeen == scan ||
          d.openPorts.any((p) => !old.openPorts.contains(p))) {
        continue;
      }
      net.devices.remove(old.ip);
      net.devices[d.ip] = Device.fromJson({
        ...d.toJson(),
        'firstSeen': old.firstSeen.toIso8601String(),
        'label': old.label,
        'trusted': old.trusted,
        'flagged': old.flagged,
        'kind': old.kind,
        'watched': old.watched,
        'accepted': old.accepted.where(d.openPorts.contains).toList(),
        'newPorts': old.newPorts.where(d.openPorts.contains).toList(),
      });
      net.events.removeWhere(
        (e) => e.at == scan && e.text == 'New device ${d.ip}',
      );
      final name = old.label ?? d.name!;
      net.log(scan, '$name moved from ${old.ip} to ${d.ip}');
      moved.add((from: old.ip, to: d.ip, name: name));
    }
    return moved;
  }

  void accept(String key, Device d, int port, bool accepted, DateTime at) {
    d.accepted = [
      for (final p in d.accepted)
        if (p != port) p,
      if (accepted) port,
    ];
    if (accepted) d.newPorts = d.newPorts.where((p) => p != port).toList();
    network(key).log(
      at,
      '${d.label ?? d.ip}: ${accepted ? 'accepted' : 'no longer accepts'} '
      'port $port',
    );
  }

  /// Adds what a deep scan found. It only adds: a port that timed out among so
  /// many is left for a normal scan to close. Returns the ports not seen before.
  List<int> addDeep(
    String key,
    Device d,
    List<int> open,
    Map<int, String> banners,
    List<String> findings,
    DateTime at,
  ) {
    final added = open.where((p) => !d.openPorts.contains(p)).toList();
    d
      ..openPorts = ([...d.openPorts, ...added]..sort())
      ..watched = ({
        ...d.watched,
        ...open.where((p) => !ports.containsKey(p)),
      }.toList()..sort())
      ..banners = {...d.banners, ...banners}
      ..findings = ({...d.findings, ...findings}.toList()..sort());
    if (added.isNotEmpty) {
      network(key)
          .log(at, '${d.label ?? d.ip}: deep scan found ${added.join(', ')}');
    }
    return added;
  }

  /// Removes ports the network answers itself from what was saved. Returns
  /// the addresses that had nothing else, which may never have existed.
  Set<String> ignorePorts(String key, Set<int> ignored) {
    final emptied = <String>{};
    if (ignored.isEmpty) return emptied;
    List<int> kept(List<int> list) => [
      for (final p in list)
        if (!ignored.contains(p)) p,
    ];
    for (final d in network(key).devices.values) {
      // Includes ones an earlier, stopped scan already emptied.
      if (d.openPorts.isEmpty) emptied.add(d.ip);
      if (!d.openPorts.any(ignored.contains)) continue;
      d
        ..openPorts = kept(d.openPorts)
        ..newPorts = kept(d.newPorts)
        ..missed = kept(d.missed)
        ..watched = kept(d.watched)
        ..banners = {
          for (final e in d.banners.entries)
            if (!ignored.contains(e.key)) e.key: e.value,
        };
      if (d.openPorts.isEmpty) emptied.add(d.ip);
    }
    return emptied;
  }

  /// After a full scan: forgets the [doubtful] addresses that did not answer
  /// and that the user never said anything about.
  void dropPhantoms(String key, Set<String> doubtful, DateTime scan) {
    final net = network(key);
    net.devices.removeWhere(
      (ip, d) =>
          doubtful.contains(ip) &&
          d.lastSeen != scan &&
          !d.trusted &&
          d.label == null &&
          d.kind == null &&
          d.name == null &&
          d.accepted.isEmpty &&
          d.services.isEmpty,
    );
  }

  void forget(String subnet, String ip) => network(subnet).devices.remove(ip);

  Future<void> _writing = Future.value();

  /// Writes one at a time, replacing the file in a single step.
  Future<void> save() => _writing = _writing.catchError((_) {}).then((_) async {
    final json = jsonEncode({
      for (final MapEntry(:key, :value) in _networks.entries)
        if (value.isSaved)
          key: {
            'baselined': value.baselined,
            'lastScan': value.lastScan?.toIso8601String(),
            'gateway': value.gateway,
            'dns': value.dns,
            'bssids': value.bssids,
            'auto': value.auto,
            'router': value.router,
            'ssid': value.ssid,
            'security': value.security,
            'events': [
              for (final e in value.events)
                {'at': e.at.toIso8601String(), 'text': e.text},
            ],
            'scores': [
              for (final e in value.scores)
                {'at': e.at.toIso8601String(), 'score': e.score},
            ],
            'devices': [for (final d in value.devices.values) d.toJson()],
          },
    });
    final temp = File('${_file.path}.tmp');
    await temp.writeAsString(json, flush: true);
    await temp.rename(_file.path);
    _stamp = _onDisk;
  });
}

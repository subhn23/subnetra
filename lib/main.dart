import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart' show TextInputAction;
import 'package:flutter/widgets.dart';
import 'package:path_provider/path_provider.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'alerts.dart';
import 'app_lock.dart';
import 'attack.dart';
import 'auto_scan.dart';
import 'button_row.dart';
import 'device_list.dart';
import 'device_page.dart';
import 'device_type.dart';
import 'evil_twin.dart';
import 'extras_channel.dart';
import 'discovery.dart';
import 'inventory.dart';
import 'mark.dart';
import 'netinfo.dart';
import 'picker.dart';
import 'report.dart';
import 'tools_page.dart';
import 'scanner.dart';
import 'subnet.dart';

Future<Inventory> _loadSaved() async => Inventory.load(
  File('${(await getApplicationSupportDirectory()).path}/devices.json'),
);

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // Known before the first frame, so a locked app never shows its lists.
  runApp(
    SubnetraApp(
      load: _loadSaved,
      locked: await lockEnabled(),
      findPrefix: currentPrefix,
    ),
  );
}

Future<int?> _noPrefix() async => null;

/// Started by Android for a scheduled scan, without a screen.
@pragma('vm:entry-point')
Future<void> backgroundScan() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final found = await autoScan(await _loadSaved());
    if (found != null) await notify(found.title, found.text);
  } finally {
    await jobDone();
  }
}

class SubnetraApp extends StatelessWidget {
  const SubnetraApp({
    super.key,
    required this.load,
    this.findIp = localIp,
    this.findWifi = currentWifi,
    this.findPrefix = _noPrefix,
    this.locked = false,
  });

  final Future<Inventory> Function() load;
  final Future<String?> Function() findIp;
  final Future<Wifi?> Function() findWifi;
  final Future<int?> Function() findPrefix;
  final bool locked;

  @override
  Widget build(BuildContext context) => SuApp(
    title: 'Subnetra',
    accent: SuAccents.teal.seed,
    home: LockGate(
      locked: locked,
      child: ScanPage(
        load: load,
        findIp: findIp,
        findWifi: findWifi,
        findPrefix: findPrefix,
      ),
    ),
  );
}

enum _Tab { scan, devices, subnets, tools }

class ScanPage extends StatefulWidget {
  const ScanPage({
    super.key,
    required this.load,
    required this.findIp,
    required this.findWifi,
    required this.findPrefix,
  });

  final Future<Inventory> Function() load;
  final Future<String?> Function() findIp;
  final Future<Wifi?> Function() findWifi;
  final Future<int?> Function() findPrefix;

  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> with WidgetsBindingObserver {
  final _subnetField = TextEditingController();
  final _nameField = TextEditingController();

  /// Ticks on every change here, so an open device page stays current.
  final _changes = ValueNotifier(0);
  Inventory? _inventory;
  StreamSubscription<Host?>? _scan;
  StreamSubscription<Host?>? _find;
  final _found = <String>{};
  bool _finding = false;
  String? _ip;
  String? _subnet;

  /// The subnet size chosen beside the address.
  int _bits = 24;
  String? _error;
  String _status = '';
  double _progress = 0;
  bool _busy = false;
  final _alerts = <String>{};
  final _opened = <String, List<int>>{};
  var _routeChanges = <String>[];
  var _wifi = <String>[];
  Wifi? _connected;
  TwinWarning? _twin;
  Map<String, Set<String>> _announced = {};
  var _tab = _Tab.scan;

  /// Set by tapping a risk count; the device list then shows only that level.
  Risk? _only;
  final _searchField = TextEditingController();
  var _sort = DeviceSort.address;

  /// The size of the phone's own subnet, if Android says.
  int? _prefix;

  /// Times the running scan or search, to estimate what is left.
  final _clock = Stopwatch();

  /// What the last full scan found different.
  var _summary = <String>[];

  /// Ports the network answers itself on the subnet last scanned, and the
  /// saved addresses that had only those.
  var _ignored = <int>{};
  var _doubtful = <String>{};

  @override
  void setState(VoidCallback fn) {
    super.setState(fn);
    _changes.value++;
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _open();
  }

  /// The phone may have moved to another network while the app was away.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && !_busy && !_finding) _locate();
  }

  Future<void> _open() async {
    final inventory = await widget.load();
    if (!mounted) return;
    _inventory = inventory;
    await _locate();
  }

  /// Fills in the subnet, and the name if this Wi-Fi was scanned before.
  Future<void> _locate() async {
    if (_inventory == null) return;
    // Pick up what a scheduled scan saved while the app was away.
    if (_inventory!.isStale) {
      final fresh = await _inventory!.reload();
      if (!mounted) return;
      setState(() => _inventory = fresh);
    }
    final ip = await widget.findIp();
    final wifi = ip == null ? null : await widget.findWifi();
    final prefix = ip == null ? null : await widget.findPrefix();
    if (!mounted) return;
    _checkTwin(wifi);
    _prefix = prefix;
    final moved = ip != _ip;
    final known = wifi == null ? null : _inventory!.keyForBssid(wifi.bssid);
    setState(() {
      _ip = ip;
      if (ip == null) return;
      var subnet = _ownSubnet(ip);
      var name = _nameField.text;
      if (known != null && inSubnet(ip, splitKey(known).$2)) {
        subnet = splitKey(known).$2;
        name = splitKey(known).$1;
      } else if (moved) {
        // Offer a name only if exactly one network uses this subnet.
        final same = [
          for (final n in _inventory!.names)
            if (_inventory!.isSaved(networkKey(n, subnet))) n,
        ];
        name = same.length == 1 ? same.single : '';
      } else {
        return;
      }
      _nameField.text = name;
      _showSubnet(subnet);
      _select(subnet);
    });
  }

  /// The phone's subnet at its real size. A list saved for the /24 is kept
  /// until one exists for that size, and very large networks start at /24.
  String _ownSubnet(String ip) {
    final narrow = prefixOf(ip);
    final bits = _prefix;
    if (bits == null || !subnetSizes.contains(bits)) return narrow;
    final real = parseSubnet(ip, bits)!;
    final saved = _inventory!.subnets;
    return !saved.containsKey(real) && saved.containsKey(narrow)
        ? narrow
        : real;
  }

  void _checkTwin(Wifi? wifi) => setState(() {
    _connected = wifi;
    _twin = wifi == null ? null : checkTwin(_inventory!, wifi);
  });

  void _trustWifi() {
    final wifi = _connected!;
    final capabilities = wifi.capabilities;
    _inventory!.trustWifi(
      wifi.ssid,
      wifi.bssid,
      capabilities == null ? null : securityLevel(capabilities),
    );
    _checkTwin(wifi);
    _save();
  }

  Future<void> _manage() async {
    final subnet = _subnet!;
    // The list on screen: a typed but unscanned name still shows the unnamed one.
    final name = splitKey(_viewKey).$1;
    final choice = await showSuDialog<_NetworkChoice>(
      context,
      builder: (_) => _NetworkDialog(name, _inventory!.countOf(name, subnet)),
    );
    if (choice == null || !mounted) return;
    final to = choice.rename;
    if (to == null) {
      _inventory!.delete(name, subnet);
    } else if (!_inventory!.rename(name, to, subnet)) {
      showSuToast(
        context,
        'Use a new, non-empty name.',
        status: SuStatus.error,
      );
      return;
    }
    _useName(to == null ? '' : splitKey(networkKey(to, subnet)).$1);
    await _save();
    await schedule(_inventory!.autoKeys.isNotEmpty);
  }

  /// Where this scan is saved.
  String get _key => networkKey(_nameField.text, _subnet!);

  /// What is on screen. A new name shows the unnamed list it is about to take.
  String get _viewKey =>
      !_inventory!.isSaved(_key) && _inventory!.isSaved(_subnet!)
      ? _subnet!
      : _key;

  void _select(String? subnet) {
    _subnet = subnet;
    _alerts.clear();
    _opened.clear();
    _routeChanges = [];
    _status = '';
    _summary = [];
    _ignored = {};
    _doubtful = {};
    _only = null;
    _searchField.clear();
  }

  void _useName(String name) {
    setState(() {
      _nameField.text = name;
      _select(_subnet);
    });
  }

  /// Shows the saved devices of the typed subnet.
  void _pick(String text) {
    final subnet = parseSubnet(text, _bits);
    setState(() {
      _error = null;
      if (subnet != _subnet) _select(subnet);
    });
  }

  void _showSubnet(String subnet) {
    _bits = bitsOf(subnet);
    _subnetField.text = addressOf(subnet);
  }

  void _editSubnet(String text) {
    // Some number keyboards offer a comma where the dot should be.
    var clean = text.replaceAll(',', '.');
    // A pasted size moves to the size list.
    final slash = clean.indexOf('/');
    final size = slash < 0 ? null : int.tryParse(clean.substring(slash + 1));
    if (subnetSizes.contains(size)) {
      _bits = size!;
      clean = clean.substring(0, slash);
    }
    if (clean != text) {
      _subnetField.value = TextEditingValue(
        text: clean,
        selection: TextSelection.collapsed(offset: clean.length),
      );
    }
    _pick(clean);
  }

  /// This phone's subnet, the ones just found and the saved ones.
  Future<void> _pickKnown() async {
    FocusManager.instance.primaryFocus?.unfocus();
    final saved = _inventory!.subnets;
    final own = _ip == null ? null : _ownSubnet(_ip!);
    final choices = <Choice<String>>[
      for (final subnet in {?own, ..._found, ...saved.keys})
        (
          value: subnet,
          title: cidrOf(subnet),
          subtitle: [
            if (_ip != null && inSubnet(_ip!, subnet)) 'This phone',
            ...?saved[subnet]?.map((n) => n.isEmpty ? 'Saved' : n),
          ].join(' · '),
        ),
    ];
    final subnet = await pickFrom<String>(
      context,
      title: 'Known subnets',
      choices: choices,
      selected: _subnet,
    );
    if (subnet == null || !mounted) return;
    // Show the list saved there, not an empty one under another name.
    final names = saved[subnet];
    if (names != null && !names.contains(_nameField.text.trim())) {
      _nameField.text = names.first;
    }
    _choose(subnet);
  }

  Future<void> _pickSize() async {
    FocusManager.instance.primaryFocus?.unfocus();
    final bits = await pickFrom<int>(
      context,
      title: 'Subnet size',
      choices: [
        for (final bits in subnetSizes)
          (
            value: bits,
            title: '/$bits',
            subtitle: '${(1 << (32 - bits)) - 2} addresses',
          ),
      ],
      selected: _bits,
    );
    if (bits == null || !mounted) return;
    _bits = bits;
    _pick(_subnetField.text);
    // The same text can now name another subnet, or none.
    setState(() {});
  }

  Widget _subnetTrailing() {
    final idle = !_busy && !_finding;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (idle && _subnetField.text.isNotEmpty)
          SuIconButton(
            icon: LucideIcons.x,
            semanticLabel: 'Clear subnet',
            onPressed: () {
              _subnetField.clear();
              _pick('');
            },
          ),
        if (idle && _inventory != null)
          SuIconButton(
            icon: LucideIcons.chevronDown,
            semanticLabel: 'Known subnets',
            onPressed: _pickKnown,
          ),
      ],
    );
  }

  Future<void> _findSubnets() async {
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _finding = true;
      _found.clear();
      _progress = 0;
      _status = 'Looking for subnets...';
    });
    _clock
      ..reset()
      ..start();
    final ip = await widget.findIp();
    if (!mounted) return;
    if (ip == null) {
      _endFind('Connect to Wi-Fi or Ethernet first.');
      return;
    }
    var done = 0;
    setState(() {
      _ip = ip;
      _found.add(prefixOf(ip));
    });
    _find = scanNetwork(gatewayCandidates, batch: 32, probe: probeGateway)
        .listen(
          (host) => setState(() {
            _progress = ++done / gatewayCandidates.length;
            if (host != null) _found.add(prefixOf(host.ip));
          }),
          onError: (Object e) => _endFind('Search failed: $e'),
          onDone: () => _endFind(
            '${_found.length} subnet(s) answered. Tap one, then Scan. '
            'Scan only networks you may test.',
          ),
          cancelOnError: true,
        );
  }

  void _endFind(String status) {
    _find?.cancel();
    _find = null;
    setState(() {
      _finding = false;
      _status = status;
      if (_found.isNotEmpty) _tab = _Tab.subnets;
    });
  }

  void _choose(String subnet) {
    _showSubnet(subnet);
    _pick(_subnetField.text);
    setState(() => _tab = _Tab.scan);
  }

  Future<void> _start() async {
    final subnet = parseSubnet(_subnetField.text, _bits);
    if (subnet == null) {
      setState(() => _error = 'Enter a private network, such as 192.168.1');
      return;
    }
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _busy = true;
      _error = null;
      _subnet = subnet;
      _progress = 0;
      _alerts.clear();
      _opened.clear();
      _routeChanges = [];
      _summary = [];
      _status = 'Listening for announcements...';
    });
    await prepareAlerts();
    await setScanning(true);
    // Without Wi-Fi the probes could leave over mobile data.
    final ip = await widget.findIp();
    if (!mounted) return;
    if (ip == null) {
      await setScanning(false);
      setState(() {
        _busy = false;
        _status = 'Connect to Wi-Fi or Ethernet first.';
      });
      return;
    }
    final inventory = _inventory!;
    inventory.adopt(subnet, _key);
    final key = _key;
    final targets = hostsOf(subnet);
    // Gateway, DNS and announcements only describe the phone's own subnet.
    final local = inSubnet(ip, subnet);
    final route = local ? await currentRoute() : null;
    final announced = local ? await discover() : <String, Set<String>>{};
    final wifi = local ? await widget.findWifi() : null;
    // Before scanning, find what would answer for addresses nobody has.
    final ignored = await interceptedPorts(
      decoysOf(subnet),
      inventory.network(key).portsToTry,
    );
    if (!mounted) return;
    final started = DateTime.now();
    final net = inventory.network(key);
    _started = started;
    _previous = net.baselined ? net.lastScan : null;
    _clock
      ..reset()
      ..start();
    var done = 0;
    setState(() {
      _ip = ip;
      _announced = announced;
      _status = 'Scanning...';
      _ignored = ignored;
      _doubtful = inventory.ignorePorts(key, ignored);
      inventory.network(key).lastScan = started;
      // A suspicious access point is not learnt until the user accepts it.
      if (wifi != null) {
        _connected = wifi;
        _twin = checkTwin(inventory, wifi);
        if (_twin == null) {
          inventory.remember(key, wifi.bssid);
          final capabilities = wifi.capabilities;
          inventory.network(key)
            ..ssid = wifi.ssid
            ..security = capabilities == null
                ? inventory.network(key).security
                : securityLevel(capabilities);
        }
      }
      if (route != null) {
        _routeChanges = inventory.watch(key, route.gateway, route.dns);
      }
    });
    _scan =
        scanNetwork(
          targets,
          probe: (ip) => probeDevice(
            ip,
            _announced[ip],
            inventory.network(key).devices[ip]?.watched ?? const [],
            ignored,
          ),
        ).listen(
          (host) => setState(() {
            done++;
            _progress = done / targets.length;
            if (host == null) return;
            final change = inventory.record(
              key,
              host,
              started,
              isSelf: host.ip == ip,
            );
            if (change.device) _alerts.add(host.ip);
            if (change.opened.isNotEmpty) _opened[host.ip] = change.opened;
          }),
          onError: (Object e) => _finish('Scan failed: $e'),
          onDone: () => _finish('Scan complete.', complete: true),
          cancelOnError: true,
        );
  }

  /// Scans again after a pull on the device list. It does not wait for the
  /// scan, which has its own progress bar.
  Future<void> _rescan() async {
    if (_busy || _finding || _inventory == null) return;
    // The reason a scan cannot start is shown on the Scan tab.
    if (parseSubnet(_subnetField.text, _bits) == null) {
      _go(_Tab.scan);
    } else if (await widget.findIp() == null) {
      if (mounted) {
        showSuToast(
          context,
          'Connect to Wi-Fi or Ethernet first.',
          status: SuStatus.error,
        );
      }
      return;
    }
    if (mounted) unawaited(_start());
  }

  Future<void> _checkWifi() async {
    setState(() => _wifi = []);
    final capabilities = await wifiCapabilities();
    // Location may only just have been allowed.
    final wifi = await widget.findWifi();
    if (!mounted) return;
    _checkTwin(wifi);
    setState(
      () => _wifi = capabilities == null
          ? ['Could not read it. Allow location and turn Location on.']
          : wifiAdvice(capabilities),
    );
  }

  /// When the running scan began, and the full one before it.
  DateTime? _started;
  DateTime? _previous;

  /// Roughly how long the running scan or search has left.
  String? get _timeLeft {
    if (!(_busy || _finding) || _progress < 0.05) return null;
    final seconds =
        (_clock.elapsed.inMilliseconds * (1 - _progress) / _progress / 1000)
            .ceil();
    return seconds < 90
        ? 'About $seconds s left'
        : 'About ${(seconds / 60).round()} min left';
  }

  /// What differs from the full scan before. Gateway and DNS have their own
  /// warning.
  List<String> _changesIn(Network net, {required bool complete}) {
    final since = _started;
    final previous = _previous;
    if (since == null || previous == null) return [];
    return [
      for (final e in net.events)
        if (!e.at.isBefore(since) &&
            !e.text.startsWith('Gateway') &&
            !e.text.startsWith('DNS'))
          e.text,
      if (complete)
        for (final d in net.sorted)
          if (d.lastSeen == previous) '${d.label ?? d.ip} did not answer',
    ];
  }

  Future<void> _finish(String status, {bool complete = false}) async {
    _scan?.cancel();
    _scan = null;
    final net = _inventory!.network(_key);
    final first = complete && !net.baselined;
    if (_ip != null && inSubnet(_ip!, _subnet!) && net.gateway != null) {
      net.router = await routerPrint(net.gateway!);
    }
    await setScanning(false);
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (complete) {
        _inventory!.dropPhantoms(_key, _doubtful, _started!);
        for (final move in _inventory!.relocate(_key, _started!)) {
          _alerts.remove(move.from);
          _alerts.remove(move.to);
        }
      }
      _summary = _changesIn(net, complete: complete);
      if (complete) {
        net.baselined = true;
        net.addScore(DateTime.now(), securityScore(net));
      }
      _status = first
          ? 'First scan saved. Mark the devices you know as trusted.'
          : status;
    });
    if (complete) {
      await updateWidget(
        net.countAt(Risk.high),
        net.countAt(Risk.medium),
        widgetLine(_key, _started!),
      );
    }
    final found = [
      if (_alerts.isNotEmpty) '${_alerts.length} new device(s)',
      if (_opened.isNotEmpty) 'new ports on ${_opened.length} device(s)',
      if (_routeChanges.isNotEmpty) 'gateway or DNS changed',
    ];
    if (found.isNotEmpty) {
      await notify(
        '${found.join(', ')} · ${splitKey(_key).$1} ${cidrOf(_subnet!)}',
        [..._routeChanges, ..._alerts, ..._openedLines(net)].join(', '),
      );
    }
    await _save();
  }

  List<String> _openedLines(Network net) => [
    for (final MapEntry(:key, :value) in _opened.entries)
      '${net.devices[key]?.label ?? key}: ${value.map(portName).join(', ')}',
  ];

  void _show(String ip) {
    FocusManager.instance.primaryFocus?.unfocus();
    final key = _viewKey;
    Navigator.of(context).push<void>(
      PageRouteBuilder(
        pageBuilder: (context, _, _) => ValueListenableBuilder(
          valueListenable: _changes,
          builder: (context, _, _) {
            final net = _inventory!.network(key);
            final d = net.devices[ip];
            if (d == null) return const SizedBox.shrink();
            return DevicePage(
              device: d,
              type: typeOf(d, isSelf: ip == _ip, isGateway: ip == net.gateway),
              isSelf: ip == _ip,
              seen: d.lastSeen == net.lastScan,
              onTrust: (v) => _trust(d, v),
              // A running scan owns the list, so no forgetting then.
              onForget: _busy
                  ? null
                  : () {
                      Navigator.of(context).pop();
                      _forget(d);
                    },
              onRename: () => _rename(d),
              onReview: () => _review(d),
              onAccept: (port, accepted) => _accept(key, d, port, accepted),
              // One scan at a time.
              onDeepScan: _busy || _finding ? null : () => _deepScan(key, ip),
              onType: () => _chooseType(d),
            );
          },
        ),
      ),
    );
  }

  Future<void> _rename(Device d) async {
    final label = await showSuDialog<String>(
      context,
      builder: (_) => _LabelDialog(d.label ?? ''),
    );
    if (label == null || !mounted) return;
    setState(() => d.label = label.trim().isEmpty ? null : label.trim());
    await _save();
  }

  Future<void> _chooseType(Device d) async {
    final kind = await pickFrom<String>(
      context,
      title: 'Device type',
      choices: [
        (value: '', title: 'Guess automatically', subtitle: null),
        for (final type in DeviceType.values)
          if (type != DeviceType.unknown)
            (value: type.name, title: type.label, subtitle: null),
      ],
      selected: d.kind ?? '',
    );
    if (kind == null || !mounted) return;
    setState(() => d.kind = kind.isEmpty ? null : kind);
    await _save();
  }

  void _accept(String key, Device d, int port, bool accepted) {
    setState(() {
      _inventory!.accept(key, d, port, accepted, DateTime.now());
      if (accepted) _opened[d.ip]?.remove(port);
      if (_opened[d.ip]?.isEmpty ?? false) _opened.remove(d.ip);
    });
    _save();
  }

  Future<void> _deepScan(String key, String ip) async {
    // Without Wi-Fi the probes could leave over mobile data.
    if (await widget.findIp() == null) {
      if (mounted) {
        showSuToast(
          context,
          'Connect to Wi-Fi or Ethernet first.',
          status: SuStatus.error,
        );
      }
      return;
    }
    if (!mounted) return;
    final result = await showSuDialog<DeepResult>(
      context,
      builder: (_) => DeepScanDialog(ip),
    );
    // Looked up again, as the list may have been reloaded meanwhile.
    final d = _inventory!.network(key).devices[ip];
    if (result == null || d == null || !mounted) return;
    if (!result.answered) {
      showSuToast(context, 'No answer from $ip.', status: SuStatus.warning);
      return;
    }
    var added = <int>[];
    setState(() {
      added = _inventory!.addDeep(
        key,
        d,
        result.open,
        result.seen.banners,
        result.seen.findings,
        DateTime.now(),
      );
    });
    showSuToast(
      context,
      '${result.open.length} open, ${added.length} not seen before.',
    );
    await _save();
  }

  void _review(Device d) {
    setState(() {
      d.newPorts = [];
      _opened.remove(d.ip);
    });
    _save();
  }

  Future<void> _setAuto(Network net, bool on) async {
    if (on) await prepareAlerts();
    setState(() => net.auto = on);
    await _save();
    await schedule(_inventory!.autoKeys.isNotEmpty);
  }

  Future<void> _save() async {
    try {
      await _inventory!.save();
    } on FileSystemException catch (e) {
      if (mounted) {
        showSuToast(context, 'Not saved: ${e.message}', status: SuStatus.error);
      }
    }
  }

  void _trust(Device d, bool trusted) {
    setState(() {
      d.trusted = trusted;
      if (trusted) {
        d.flagged = false;
        _alerts.remove(d.ip);
      }
    });
    _save();
  }

  void _forget(Device d) {
    setState(() {
      _inventory!.forget(_viewKey, d.ip);
      _alerts.remove(d.ip);
      _opened.remove(d.ip);
    });
    _save();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _changes.dispose();
    _nameField.dispose();
    _searchField.dispose();
    _scan?.cancel();
    _find?.cancel();
    _subnetField.dispose();
    super.dispose();
  }

  Widget _list(List<Widget> children) => ListView(
    // Each tab keeps its own scroll position.
    key: PageStorageKey(_tab),
    // A short list can still be pulled.
    physics: const AlwaysScrollableScrollPhysics(),
    keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
    padding: const EdgeInsets.all(SuSpace.s4),
    children: children,
  );

  void _go(_Tab tab) {
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() => _tab = tab);
  }

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final net = _subnet == null || _inventory == null
        ? null
        : _inventory!.network(_viewKey);
    final devices = net?.sorted ?? const <Device>[];
    final untrusted = devices.where((d) => !d.trusted).length;
    final counts = {
      for (final risk in Risk.values)
        risk: devices.where((d) => d.risk == risk).length,
    };
    // A level with nothing left in it no longer filters.
    final only = (counts[_only] ?? 0) > 0 ? _only : null;
    DeviceType typeFor(Device d) =>
        typeOf(d, isSelf: d.ip == _ip, isGateway: d.ip == net?.gateway);
    final query = _searchField.text;
    final typed = parseSubnet(_subnetField.text, _bits);
    final hosts = typed == null ? null : hostsOf(typed);
    final shown = sortDevices([
      for (final d in devices)
        if ((only == null || d.risk == only) &&
            matchesQuery(d, typeFor(d), query))
          d,
    ], _sort);
    final page = switch (_tab) {
      _Tab.scan => <Widget>[
        // Live while scanning; the summary takes their place afterwards.
        if (_summary.isNotEmpty)
          SuNotification(
            status: _alerts.isNotEmpty || _opened.isNotEmpty
                ? SuStatus.warning
                : SuStatus.info,
            title: 'Since the last scan',
            message: [
              ..._summary.take(8),
              if (_summary.length > 8)
                'and ${_summary.length - 8} more, under Tools',
            ].join('\n'),
          ),
        if (_ignored.isNotEmpty)
          SuNotification(
            status: SuStatus.info,
            title: 'Some ports cannot be checked here',
            message:
                'Something on the way, such as a firewall, answers on '
                '${(_ignored.toList()..sort()).join(', ')} even where no '
                'device can be. They are left out, on real devices too.',
          ),
        if (_summary.isEmpty && _alerts.isNotEmpty)
          SuNotification(
            status: SuStatus.warning,
            title: '${_alerts.length} new device(s)',
            message: _alerts.join(', '),
          ),
        if (_twin case final twin?)
          SuNotification(
            status: twin.weaker ? SuStatus.error : SuStatus.warning,
            title: twin.title,
            message: twin.weaker
                ? '${twin.message} (${evilTwinTechnique.id})'
                : twin.message,
            actionLabel: 'It is genuine',
            onAction: _trustWifi,
          ),
        if (_routeChanges.isNotEmpty)
          SuNotification(
            status: SuStatus.warning,
            title: 'Gateway or DNS changed',
            message: _routeChanges.join('\n'),
          ),
        if (_summary.isEmpty && _opened.isNotEmpty)
          SuNotification(
            status: SuStatus.warning,
            title: 'New open ports',
            message: _openedLines(net!).join('\n'),
          ),
        SuTextField(
          key: const ValueKey('name'),
          controller: _nameField,
          label: 'Network name',
          hint: 'Home, Office, Cafe',
          helper: net != null && _viewKey != _key && net.devices.isNotEmpty
              ? 'Scan to give these ${net.devices.length} devices '
                    'this name.'
              : 'Each name keeps its own device list.',
          enabled: !_busy && !_finding,
          onChanged: (_) => setState(() => _select(_subnet)),
        ),
        if (_inventory?.names case final names? when names.isNotEmpty) ...[
          const SizedBox(height: SuSpace.s2),
          Wrap(
            spacing: SuSpace.s2,
            runSpacing: SuSpace.s2,
            children: [
              for (final name in names)
                SuButton(
                  label: name,
                  kind: name == _nameField.text.trim()
                      ? SuButtonKind.secondary
                      : SuButtonKind.ghost,
                  onPressed: _busy || _finding ? null : () => _useName(name),
                ),
            ],
          ),
        ],
        if (net != null && net.isSaved && !_busy && !_finding)
          SuButton(
            label: 'Rename or delete',
            kind: SuButtonKind.ghost,
            icon: LucideIcons.settings2,
            onPressed: _manage,
          ),
        const SizedBox(height: SuSpace.s3),
        Row(
          key: const ValueKey('subnet'),
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: SuSpace.s2,
          children: [
            Expanded(
              child: SuTextField(
                controller: _subnetField,
                label: 'Subnet to scan',
                hint: '192.168.1',
                errorText: _error,
                enabled: !_busy && !_finding,
                keyboardType: const TextInputType.numberWithOptions(
                  decimal: true,
                ),
                textInputAction: TextInputAction.go,
                onChanged: _editSubnet,
                onSubmitted: (_) => _start(),
                trailing: _subnetTrailing(),
              ),
            ),
            SizedBox(
              width: 96,
              child: _SizeField(
                bits: _bits,
                onTap: _busy || _finding ? null : _pickSize,
              ),
            ),
          ],
        ),
        const SizedBox(height: SuSpace.s1),
        Text(
          hosts == null
              ? 'A private address, such as 192.168.1'
              : 'Scans ${hosts.first} to ${hosts.last}'
                    '${_bits < 24 ? ', which takes longer' : ''}',
          style: SuType.caption(c),
        ),
        const SizedBox(height: SuSpace.s2),
        SuButton(
          label: 'Wi-Fi check',
          kind: SuButtonKind.ghost,
          icon: LucideIcons.wifi,
          onPressed: _checkWifi,
        ),
        if (_wifi.isNotEmpty) Text(_wifi.join('\n'), style: SuType.body(c)),
        if (net?.gateway != null)
          Text(
            'Gateway ${net!.gateway} · DNS ${net.dns.join(', ')}',
            style: SuType.subtle(c),
          ),
        // Offered only for the network the phone is on, once scanned.
        if (net != null &&
            (net.auto ||
                net.baselined &&
                    net.router != null &&
                    _ip != null &&
                    inSubnet(_ip!, _subnet!)))
          SuSwitchTile(
            label: 'Scan this network automatically',
            value: net.auto,
            onChanged: (on) => _setAuto(net, on),
          ),
        const SizedBox(height: SuSpace.s2),
        Text(
          [
            if (net != null && net.baselined)
              'Security score ${securityScore(net)}/100',
            '${devices.length} saved · $untrusted not trusted',
          ].join('\n'),
          style: SuType.subtle(c),
        ),
      ],
      _Tab.devices => <Widget>[
        if (_timeLeft case final left? when _busy)
          Text(left, style: SuType.caption(c)),
        if (_busy)
          SuButton(
            label: 'Stop scan',
            kind: SuButtonKind.tertiary,
            icon: LucideIcons.square,
            onPressed: _scan == null ? null : () => _finish('Scan stopped.'),
          )
        else
          Text('Pull down to scan again.', style: SuType.caption(c)),
        const SizedBox(height: SuSpace.s2),
        if (devices.isEmpty)
          SuEmptyState(
            title: _busy ? 'Scanning...' : 'No saved devices',
            message: 'Scan only networks you own or may test.',
          ),
        if (devices.isNotEmpty) ...[
          SuTextField(
            controller: _searchField,
            label: 'Search',
            hint: 'Name, IP, type or port',
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: SuSpace.s3),
          SuSegmented<DeviceSort>(
            options: {for (final sort in DeviceSort.values) sort: sort.label},
            value: _sort,
            onChanged: (sort) => setState(() => _sort = sort),
          ),
          const SizedBox(height: SuSpace.s2),
        ],
        if (only != null || query.isNotEmpty) ...[
          Text(
            '${shown.length} of ${devices.length} devices',
            style: SuType.subtle(c),
          ),
          SuButton(
            label: 'Show all ${devices.length} devices',
            kind: SuButtonKind.ghost,
            icon: LucideIcons.x,
            onPressed: () => setState(() {
              _only = null;
              _searchField.clear();
            }),
          ),
        ],
        for (final d in shown)
          GestureDetector(
            key: ValueKey('$_subnet ${d.ip}'),
            onLongPress: () => copyText(context, d.ip),
            child: _DeviceTile(
              device: d,
              type: typeFor(d),
              isSelf: d.ip == _ip,
              isNew: d.flagged || _alerts.contains(d.ip),
              seen: d.lastSeen == net!.lastScan,
              onTap: () => _show(d.ip),
            ),
          ),
      ],
      _Tab.subnets => <Widget>[
        if (_found.isEmpty)
          SuEmptyState(
            title: _finding ? 'Looking for subnets...' : 'No subnets yet',
            message: 'Tap Find subnets on the Scan tab.',
          )
        else if (!_finding && _status.isNotEmpty)
          Text(_status, style: SuType.subtle(c)),
        for (final subnet in _found)
          SuListTile(
            title: cidrOf(subnet),
            subtitle: _ip != null && inSubnet(_ip!, subnet)
                ? 'This phone'
                : null,
            selected: subnet == _subnet,
            onTap: _busy ? null : () => _choose(subnet),
          ),
      ],
      _Tab.tools => const <Widget>[],
    };
    final typing = MediaQuery.viewInsetsOf(context).bottom > 0;
    final viewed = _subnet == null ? null : _viewKey;
    // The system back button returns to the first tab before leaving the app.
    return PopScope(
      canPop: _tab == _Tab.scan,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _go(_Tab.scan);
      },
      // Makes room for the keyboard, and keeps navigation within thumb reach.
      child: SuAdaptiveScaffold(
        selectedIndex: _tab.index,
        onSelected: (i) => _go(_Tab.values[i]),
        destinations: [
          const SuDestination(label: 'Scan', icon: LucideIcons.scanLine),
          SuDestination(
            label: 'Devices (${devices.length})',
            icon: LucideIcons.monitorSmartphone,
          ),
          SuDestination(
            label: 'Subnets (${_found.length})',
            icon: LucideIcons.network,
          ),
          const SuDestination(label: 'Tools', icon: LucideIcons.wrench),
        ],
        body: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SuPageHeader(
              title: 'Subnetra',
              subtitle: _ip == null ? 'Not on Wi-Fi' : 'This phone: $_ip',
              leading: CustomPaint(
                size: const Size.square(32),
                painter: _MarkPainter(c.accentText),
              ),
            ),
            // The keyboard leaves little height, so the counts step aside.
            if (!typing)
              Padding(
                padding: const EdgeInsets.fromLTRB(
                  SuSpace.s4,
                  SuSpace.s3,
                  SuSpace.s4,
                  0,
                ),
                child: Row(
                  spacing: SuSpace.s2,
                  children: [
                    for (final risk in Risk.values.reversed)
                      Expanded(
                        child: _RiskCount(
                          risk: risk,
                          count: counts[risk]!,
                          selected: risk == only,
                          onTap: counts[risk] == 0
                              ? null
                              : () => setState(() {
                                  _only = risk == only ? null : risk;
                                  _tab = _Tab.devices;
                                }),
                        ),
                      ),
                  ],
                ),
              ),
            // Above the content, so a running scan shows on every tab.
            if (_busy || _finding) SuProgressBar(value: _progress),
            Expanded(
              child: _tab == _Tab.tools
                  ? ToolsPage(
                      network: viewed == null
                          ? null
                          : _inventory?.network(viewed),
                      title: viewed == null
                          ? ''
                          : '${splitKey(viewed).$1} ${cidrOf(_subnet!)}'.trim(),
                      onStopAccepting: (d, port) =>
                          _accept(viewed!, d, port, false),
                    )
                  : _tab == _Tab.scan
                  ? SingleChildScrollView(
                      key: const PageStorageKey(_Tab.scan),
                      keyboardDismissBehavior:
                          ScrollViewKeyboardDismissBehavior.onDrag,
                      padding: const EdgeInsets.all(SuSpace.s4),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: page,
                      ),
                    )
                  : _tab == _Tab.devices
                  ? SuRefresh(onRefresh: _rescan, child: _list(page))
                  : _list(page),
            ),
            if (_tab == _Tab.scan)
              Padding(
                padding: const EdgeInsets.all(SuSpace.s3),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: SuSpace.s2,
                  children: [
                    if (_status.isNotEmpty)
                      Text(
                        [_status, ?_timeLeft].join(' '),
                        style: SuType.subtle(c),
                      ),
                    ButtonRow(
                      children: [
                        SuButton(
                          label: _busy ? 'Stop' : 'Scan',
                          icon: _busy ? LucideIcons.square : LucideIcons.radar,
                          onPressed: _inventory == null || _finding
                              ? null
                              : !_busy
                              ? _start
                              : _scan == null
                              ? null
                              : () => _finish('Scan stopped.'),
                        ),
                        SuButton(
                          label: _finding ? 'Stop search' : 'Find subnets',
                          kind: SuButtonKind.tertiary,
                          icon: _finding ? LucideIcons.square : null,
                          onPressed: _inventory == null || _busy
                              ? null
                              : !_finding
                              ? _findSubnets
                              : _find == null
                              ? null
                              : () => _endFind('Search stopped.'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

/// Looks like the address field beside it and opens the list of sizes.
class _SizeField extends StatelessWidget {
  const _SizeField({required this.bits, required this.onTap});

  final int bits;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('Size', style: SuType.caption(c)),
        const SizedBox(height: SuSpace.s2),
        Semantics(
          button: true,
          enabled: onTap != null,
          label: 'Subnet size /$bits',
          excludeSemantics: true,
          onTap: onTap,
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: onTap,
            child: Container(
              height: 48,
              padding: const EdgeInsets.symmetric(horizontal: SuSpace.s3),
              decoration: BoxDecoration(
                color: c.layerRaised,
                border: Border(bottom: BorderSide(color: c.borderStrong)),
              ),
              child: Row(
                children: [
                  Expanded(child: Text('/$bits', style: SuType.body(c))),
                  Icon(LucideIcons.chevronDown, size: 18, color: c.text),
                ],
              ),
            ),
          ),
        ),
      ],
    );
  }
}

/// How many devices are at one risk level.
class _RiskCount extends StatelessWidget {
  const _RiskCount({
    required this.risk,
    required this.count,
    required this.selected,
    required this.onTap,
  });

  final Risk risk;
  final int count;
  final bool selected;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final color = _riskColors(c)[risk]!;
    final label = '${risk.name[0].toUpperCase()}${risk.name.substring(1)}';
    return Semantics(
      button: true,
      selected: selected,
      label: '$count $label risk',
      excludeSemantics: true,
      onTap: onTap,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: onTap,
        child: Container(
          constraints: const BoxConstraints(minHeight: 48),
          alignment: Alignment.center,
          decoration: BoxDecoration(
            color: c.layer,
            border: Border.all(
              color: selected ? color : c.border,
              width: selected ? 2 : 1,
            ),
          ),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            spacing: SuSpace.s2,
            children: [
              Text(
                '$count',
                style: SuType.body(c).copyWith(
                  color: color,
                  fontSize: 20,
                  fontWeight: FontWeight.w600,
                ),
              ),
              Text(label, style: SuType.caption(c)),
            ],
          ),
        ),
      ),
    );
  }
}

class _MarkPainter extends CustomPainter {
  const _MarkPainter(this.color);
  final Color color;

  @override
  void paint(Canvas canvas, Size size) =>
      paintMark(canvas, size.width, size.width, color);

  @override
  bool shouldRepaint(_MarkPainter old) => old.color != color;
}

/// Null [rename] means delete.
typedef _NetworkChoice = ({String? rename});

class _NetworkDialog extends StatefulWidget {
  const _NetworkDialog(this.name, this.devices);
  final String name;
  final int devices;

  @override
  State<_NetworkDialog> createState() => _NetworkDialogState();
}

class _NetworkDialogState extends State<_NetworkDialog> {
  late final _text = TextEditingController(text: widget.name);
  bool _confirming = false;

  void _close(String? rename) =>
      Navigator.of(context).pop<_NetworkChoice>((rename: rename));

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => SuDialog(
    title: widget.name.isEmpty ? 'Unnamed network' : widget.name,
    actions: [
      SuButton(
        label: 'Cancel',
        kind: SuButtonKind.secondary,
        onPressed: () => Navigator.of(context).pop(),
      ),
      SuButton(label: 'Rename', onPressed: () => _close(_text.text)),
    ],
    child: Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SuTextField(controller: _text, hint: 'Home'),
        const SizedBox(height: SuSpace.s4),
        // Two taps, as there is no undo.
        SuButton(
          label: _confirming
              ? 'Delete ${widget.devices} devices for good'
              : 'Delete network',
          kind: SuButtonKind.ghost,
          icon: LucideIcons.trash2,
          onPressed: _confirming
              ? () => _close(null)
              : () => setState(() => _confirming = true),
        ),
      ],
    ),
  );
}

class _LabelDialog extends StatefulWidget {
  const _LabelDialog(this.initial);
  final String initial;

  @override
  State<_LabelDialog> createState() => _LabelDialogState();
}

class _LabelDialogState extends State<_LabelDialog> {
  late final _text = TextEditingController(text: widget.initial);

  final _focus = FocusNode();

  void _done() => Navigator.of(context).pop(_text.text);

  // The field's own autofocus does not take inside a dialog.
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _focus.requestFocus();
    });
  }

  @override
  void dispose() {
    _text.dispose();
    _focus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => SuDialog(
    title: 'Device label',
    actions: [
      SuButton(
        label: 'Cancel',
        kind: SuButtonKind.secondary,
        onPressed: () => Navigator.of(context).pop(),
      ),
      SuButton(label: 'Save', onPressed: _done),
    ],
    child: SuTextField(
      controller: _text,
      hint: 'Hall camera',
      helper: 'Leave empty to remove the label.',
      focusNode: _focus,
      onSubmitted: (_) => _done(),
    ),
  );
}

Map<Risk, Color> _riskColors(SuColors c) => {
  Risk.info: c.positive,
  Risk.medium: c.notice,
  Risk.high: c.negative,
};

class _DeviceTile extends StatelessWidget {
  const _DeviceTile({
    required this.device,
    required this.type,
    required this.isSelf,
    required this.isNew,
    required this.seen,
    required this.onTap,
  });

  final Device device;
  final DeviceType type;
  final bool isSelf;
  final bool isNew;
  final bool seen;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final d = device;
    final risk = d.risk;
    final count = d.openPorts.length;
    return SuListTile(
      leading: Icon(type.icon, color: _riskColors(c)[risk]),
      title: d.label ?? d.ip,
      subtitle: [
        if (d.label != null) d.ip,
        ?modelOf(d),
        if (type != DeviceType.unknown) type.label,
        if (d.newPorts.isNotEmpty) 'NEW PORT',
        if (isSelf)
          'this phone'
        else if (isNew)
          'NEW'
        else if (d.trusted)
          'trusted',
        if (count == 0) 'no open ports' else '$count open',
        if (count != d.riskPorts.length)
          '${count - d.riskPorts.length} accepted',
        if (risk != Risk.info) '${risk.name} risk',
        if (!seen) 'not seen',
      ].join(' · '),
      trailing: Icon(LucideIcons.chevronRight, color: c.textSubtle),
      onTap: onTap,
    );
  }
}

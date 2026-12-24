import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:path_provider/path_provider.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'alerts.dart';
import 'inventory.dart';
import 'mark.dart';
import 'scanner.dart';

void main() {
  runApp(
    SubnetraApp(
      load: () async => Inventory.load(
        File('${(await getApplicationSupportDirectory()).path}/devices.json'),
      ),
    ),
  );
}

class SubnetraApp extends StatelessWidget {
  const SubnetraApp({super.key, required this.load, this.findIp = localIp});

  final Future<Inventory> Function() load;
  final Future<String?> Function() findIp;

  @override
  Widget build(BuildContext context) => SuApp(
    title: 'Subnetra',
    accent: SuAccents.teal.seed,
    home: ScanPage(load: load, findIp: findIp),
  );
}

class ScanPage extends StatefulWidget {
  const ScanPage({super.key, required this.load, required this.findIp});

  final Future<Inventory> Function() load;
  final Future<String?> Function() findIp;

  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> {
  final _subnetField = TextEditingController();
  Inventory? _inventory;
  StreamSubscription<Host?>? _scan;
  String? _ip;
  String? _subnet;
  String? _error;
  String _status = '';
  double _progress = 0;
  bool _busy = false;
  final _alerts = <String>{};

  @override
  void initState() {
    super.initState();
    _open();
  }

  Future<void> _open() async {
    final inventory = await widget.load();
    final ip = await widget.findIp();
    if (!mounted) return;
    setState(() {
      _inventory = inventory;
      _ip = ip;
      if (ip != null) {
        _subnet = prefixOf(ip);
        _subnetField.text = '$_subnet.0/24';
      }
    });
  }

  /// Shows the saved devices of the typed subnet.
  void _pick(String text) {
    final subnet = parseSubnet(text);
    setState(() {
      _error = null;
      if (subnet != _subnet) {
        _subnet = subnet;
        _alerts.clear();
        _status = '';
      }
    });
  }

  Future<void> _start() async {
    final subnet = parseSubnet(_subnetField.text);
    if (subnet == null) {
      setState(() => _error = 'Enter a private /24, such as 192.168.1.0/24');
      return;
    }
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _busy = true;
      _error = null;
      _subnet = subnet;
      _progress = 0;
      _alerts.clear();
      _status = 'Scanning...';
    });
    await prepareAlerts();
    // Without Wi-Fi the probes could leave over mobile data.
    final ip = await widget.findIp();
    if (!mounted) return;
    if (ip == null) {
      setState(() {
        _busy = false;
        _status = 'Connect to Wi-Fi or Ethernet first.';
      });
      return;
    }
    final inventory = _inventory!;
    final targets = subnetHosts('$subnet.0');
    final started = DateTime.now();
    var done = 0;
    setState(() {
      _ip = ip;
      inventory.network(subnet).lastScan = started;
    });
    _scan = scanNetwork(targets).listen(
      (host) => setState(() {
        done++;
        _progress = done / targets.length;
        if (host != null &&
            inventory.record(subnet, host, started, isSelf: host.ip == ip)) {
          _alerts.add(host.ip);
        }
      }),
      onError: (Object e) => _finish('Scan failed: $e'),
      onDone: () => _finish('Scan complete.', complete: true),
      cancelOnError: true,
    );
  }

  Future<void> _finish(String status, {bool complete = false}) async {
    _scan?.cancel();
    _scan = null;
    final net = _inventory!.network(_subnet!);
    final first = complete && !net.baselined;
    setState(() {
      _busy = false;
      if (complete) net.baselined = true;
      _status = first
          ? 'First scan saved. Mark the devices you know as trusted.'
          : status;
    });
    if (_alerts.isNotEmpty) {
      await notify(
        '${_alerts.length} new device(s) on $_subnet.0/24',
        _alerts.join(', '),
      );
    }
    await _save();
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
      if (trusted) _alerts.remove(d.ip);
    });
    _save();
  }

  void _forget(Device d) {
    setState(() {
      _inventory!.forget(_subnet!, d.ip);
      _alerts.remove(d.ip);
    });
    _save();
  }

  @override
  void dispose() {
    _scan?.cancel();
    _subnetField.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final net = _subnet == null ? null : _inventory?.network(_subnet!);
    final devices = net?.sorted ?? const <Device>[];
    final untrusted = devices.where((d) => !d.trusted).length;
    return SafeArea(
      child: ListView(
        children: [
          SuPageHeader(
            title: 'Subnetra',
            subtitle: _ip == null ? 'Not on Wi-Fi' : 'This phone: $_ip',
            leading: CustomPaint(
              size: const Size.square(32),
              painter: _MarkPainter(c.accentText),
            ),
          ),
          Padding(
            padding: const EdgeInsets.all(SuSpace.s4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SuTextField(
                  controller: _subnetField,
                  label: 'Subnet to scan',
                  hint: '192.168.1.0/24',
                  errorText: _error,
                  enabled: !_busy,
                  keyboardType: TextInputType.text,
                  onChanged: _pick,
                ),
                const SizedBox(height: SuSpace.s3),
                SuButton(
                  label: _busy ? 'Stop' : 'Scan',
                  icon: _busy ? LucideIcons.square : LucideIcons.radar,
                  onPressed: _inventory == null
                      ? null
                      : !_busy
                      ? _start
                      : _scan == null
                      ? null
                      : () => _finish('Scan stopped.'),
                ),
                if (_busy) ...[
                  const SizedBox(height: SuSpace.s3),
                  SuProgressBar(value: _progress),
                ],
                const SizedBox(height: SuSpace.s2),
                Text(
                  [
                    if (_status.isNotEmpty) _status,
                    '${devices.length} saved · $untrusted not trusted',
                  ].join('\n'),
                  style: SuType.subtle(c),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: SuSpace.s4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_alerts.isNotEmpty)
                  SuNotification(
                    status: SuStatus.warning,
                    title: '${_alerts.length} new device(s)',
                    message: _alerts.join(', '),
                  ),
                if (devices.isEmpty && !_busy)
                  const SuEmptyState(
                    title: 'No saved devices',
                    message: 'Scan only networks you own or may test.',
                  ),
                for (final d in devices)
                  _DeviceTile(
                    key: ValueKey('$_subnet ${d.ip}'),
                    device: d,
                    isSelf: d.ip == _ip,
                    isNew: _alerts.contains(d.ip),
                    seen: d.lastSeen == net!.lastScan,
                    // A running scan owns the list, so no forgetting then.
                    onTrust: (v) => _trust(d, v),
                    onForget: _busy ? null : () => _forget(d),
                  ),
              ],
            ),
          ),
        ],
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

String _when(DateTime t) => t.toString().substring(0, 16);

class _DeviceTile extends StatelessWidget {
  const _DeviceTile({
    super.key,
    required this.device,
    required this.isSelf,
    required this.isNew,
    required this.seen,
    required this.onTrust,
    required this.onForget,
  });

  final Device device;
  final bool isSelf;
  final bool isNew;
  final bool seen;
  final ValueChanged<bool> onTrust;
  final VoidCallback? onForget;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final colors = {
      Risk.info: c.positive,
      Risk.medium: c.notice,
      Risk.high: c.negative,
    };
    final d = device;
    return SuAccordion(
      title: [
        d.ip,
        if (isSelf)
          'this phone'
        else if (isNew)
          'NEW'
        else if (d.trusted)
          'trusted',
        if (riskOf(d.openPorts) != Risk.info)
          '${riskOf(d.openPorts).name} risk',
        if (!seen) 'not seen',
      ].join(' · '),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (d.name != null) Text(d.name!, style: SuType.code(c)),
          Text(
            'First seen ${_when(d.firstSeen)}\nLast seen ${_when(d.lastSeen)}',
            style: SuType.subtle(c),
          ),
          if (d.openPorts.isEmpty)
            Text('No checked ports open', style: SuType.body(c)),
          for (final port in d.openPorts)
            Padding(
              padding: const EdgeInsets.only(top: SuSpace.s3),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '$port · ${ports[port]?.service ?? 'unknown'}',
                    style: SuType.body(c).copyWith(
                      color: colors[ports[port]?.risk ?? Risk.info],
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text(ports[port]?.advice ?? '', style: SuType.subtle(c)),
                ],
              ),
            ),
          SuSwitchTile(label: 'Trusted', value: d.trusted, onChanged: onTrust),
          if (onForget != null)
            SuButton(
              label: 'Forget device',
              kind: SuButtonKind.ghost,
              icon: LucideIcons.trash2,
              onPressed: onForget,
            ),
        ],
      ),
    );
  }
}

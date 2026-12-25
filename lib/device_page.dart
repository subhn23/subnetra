import 'dart:async';

import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'attack.dart';
import 'button_row.dart';
import 'cve.dart';
import 'device_type.dart';
import 'extras_channel.dart';
import 'inventory.dart';
import 'probes.dart';
import 'scanner.dart';
import 'subnet.dart';

String portName(int port) => '$port ${portInfo(port)?.service ?? 'unknown'}';

/// The web page to open for a device, preferring an encrypted one. Null if no
/// web port is open.
String? adminUrl(Device d) {
  const web = {
    443: 'https',
    8443: 'https',
    10000: 'https',
    80: 'http',
    8080: 'http',
    8000: 'http',
    8081: 'http',
    8888: 'http',
    5000: 'http',
  };
  for (final MapEntry(key: port, value: scheme) in web.entries) {
    if (d.openPorts.contains(port)) return '$scheme://${d.ip}:$port/';
  }
  return null;
}

/// Puts [text] on the clipboard and says so.
void copyText(BuildContext context, String text) {
  Clipboard.setData(ClipboardData(text: text));
  showSuToast(context, 'Copied $text');
}

String _when(DateTime t) => t.toString().substring(0, 16);

/// Everything known about one device, and what can be done with it.
class DevicePage extends StatelessWidget {
  const DevicePage({
    super.key,
    required this.device,
    required this.type,
    required this.isSelf,
    required this.seen,
    required this.onTrust,
    required this.onForget,
    required this.onRename,
    required this.onReview,
    required this.onAccept,
    required this.onDeepScan,
    required this.onType,
  });

  final Device device;
  final DeviceType type;
  final bool isSelf;
  final bool seen;
  final ValueChanged<bool> onTrust;
  final VoidCallback? onForget;
  final VoidCallback onRename;
  final VoidCallback onReview;
  final void Function(int port, bool accepted) onAccept;
  final VoidCallback? onDeepScan;
  final VoidCallback onType;

  /// What can be done about one open port.
  Widget _actions(BuildContext context, int port) {
    final banner = device.banners[port];
    final product = banner == null ? null : productOf(banner);
    final accepted = device.accepted.contains(port);
    final buttons = [
      if (product != null)
        SuButton(
          label: 'Look up CVEs',
          kind: SuButtonKind.ghost,
          icon: LucideIcons.bug,
          onPressed: () =>
              showSuDialog<void>(context, builder: (_) => _CveDialog(product)),
        ),
      // Only a port that counts as risk can be accepted.
      if ((portInfo(port)?.risk ?? Risk.info) != Risk.info)
        SuButton(
          label: accepted ? 'Stop accepting' : 'Accept risk',
          kind: SuButtonKind.ghost,
          icon: accepted ? LucideIcons.undo2 : LucideIcons.shieldCheck,
          onPressed: () => onAccept(port, !accepted),
        ),
    ];
    return switch (buttons.length) {
      0 => const SizedBox.shrink(),
      1 => buttons.single,
      _ => ButtonRow(children: buttons),
    };
  }

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final colors = {
      Risk.info: c.positive,
      Risk.medium: c.notice,
      Risk.high: c.negative,
    };
    final d = device;
    final risk = d.risk;
    // Opaque, or the list underneath would show through.
    return ColoredBox(
      color: c.background,
      child: SafeArea(
        child: ListView(
          children: [
            SuPageHeader(
              title: d.label ?? d.ip,
              subtitle: [
                if (isSelf)
                  'This phone'
                else if (d.trusted)
                  'Trusted'
                else
                  'Not trusted',
                if (risk != Risk.info) '${risk.name} risk',
                if (!seen) 'not seen in last scan',
              ].join(' · '),
              leading: SuIconButton(
                icon: LucideIcons.arrowLeft,
                semanticLabel: 'Back',
                onPressed: () => Navigator.of(context).pop(),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(SuSpace.s4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // Hold either one to copy it.
                  for (final text in [d.ip, ?d.name])
                    GestureDetector(
                      behavior: HitTestBehavior.opaque,
                      onLongPress: () => copyText(context, text),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 2),
                        child: Text(text, style: SuType.code(c)),
                      ),
                    ),
                  if (type != DeviceType.unknown)
                    Text(
                      d.kind == null
                          ? 'Looks like: ${type.label}'
                          : 'Type: ${type.label}',
                      style: SuType.body(c),
                    ),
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
                            [
                              portName(port),
                              if (d.newPorts.contains(port)) 'NEW',
                              if (d.accepted.contains(port)) 'accepted',
                            ].join(' · '),
                            style: SuType.body(c).copyWith(
                              color: d.accepted.contains(port)
                                  ? c.textSubtle
                                  : colors[portInfo(port)?.risk ?? Risk.info],
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          Text(
                            portInfo(port)?.advice ?? '',
                            style: SuType.subtle(c),
                          ),
                          if (portTechniques[port] case final t?)
                            Text(
                              'ATT&CK ${t.id} · ${t.name}',
                              style: SuType.caption(c),
                            ),
                          if (d.banners[port] case final banner?)
                            Text(banner, style: SuType.code(c)),
                          _actions(context, port),
                        ],
                      ),
                    ),
                  for (final finding in d.findings)
                    Padding(
                      padding: const EdgeInsets.only(top: SuSpace.s3),
                      child: Text(finding, style: SuType.body(c)),
                    ),
                  if (d.services.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: SuSpace.s3),
                      child: Text(
                        d.services.join('\n'),
                        style: SuType.subtle(c),
                      ),
                    ),
                  const SizedBox(height: SuSpace.s3),
                  ButtonRow(
                    children: [
                      if (adminUrl(d) case final url?)
                        SuButton(
                          label: 'Admin page',
                          kind: SuButtonKind.tertiary,
                          icon: LucideIcons.externalLink,
                          onPressed: () async {
                            if (!await openWeb(url) && context.mounted) {
                              showSuToast(
                                context,
                                'No browser could open $url',
                                status: SuStatus.error,
                              );
                            }
                          },
                        ),
                      SuButton(
                        label: 'Deep scan',
                        kind: SuButtonKind.tertiary,
                        icon: LucideIcons.scanSearch,
                        onPressed: onDeepScan,
                      ),
                    ],
                  ),
                  if (d.newPorts.isNotEmpty)
                    SuButton(
                      label: 'Mark ports reviewed',
                      kind: SuButtonKind.tertiary,
                      icon: LucideIcons.check,
                      onPressed: onReview,
                    ),
                  SuSwitchTile(
                    label: 'Trusted',
                    value: d.trusted,
                    onChanged: onTrust,
                  ),
                  ButtonRow(
                    children: [
                      SuButton(
                        label: d.label == null ? 'Add label' : 'Edit label',
                        kind: SuButtonKind.ghost,
                        icon: LucideIcons.pencil,
                        onPressed: onRename,
                      ),
                      SuButton(
                        label: 'Change type',
                        kind: SuButtonKind.ghost,
                        icon: LucideIcons.shapes,
                        onPressed: onType,
                      ),
                    ],
                  ),
                  if (onForget != null)
                    SuButton(
                      label: 'Forget device',
                      kind: SuButtonKind.ghost,
                      icon: LucideIcons.trash2,
                      onPressed: onForget,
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

typedef DeepResult = ({List<int> open, Inspection seen, bool answered});

/// Asks first, then shows progress. Closes with the result, or null if the
/// user cancels.
class DeepScanDialog extends StatefulWidget {
  const DeepScanDialog(this.ip, {super.key});
  final String ip;

  @override
  State<DeepScanDialog> createState() => _DeepScanDialogState();
}

class _DeepScanDialogState extends State<DeepScanDialog> {
  StreamSubscription<Object>? _scan;
  double _progress = 0;
  int _count = 0;

  bool _starting = false;

  Future<void> _start() async {
    setState(() => _starting = true);
    // Leave out what would answer even with no device there.
    final ignored = await interceptedPorts(
      decoysOf(prefixOf(widget.ip)),
      deepTargets,
    );
    if (!mounted) return;
    var last = (open: <int>[], answered: false);
    setState(() {
      _scan =
          deepScan(
            widget.ip,
            targets: [...deepTargets.where((p) => !ignored.contains(p))],
          ).listen(
            (step) {
              last = (open: step.open, answered: step.answered);
              setState(() {
                _progress = step.progress;
                _count = step.open.length;
              });
            },
            onDone: () async {
              final seen = await inspect(widget.ip, last.open);
              // Cancelled meanwhile.
              if (!mounted || !(ModalRoute.of(context)?.isCurrent ?? false)) {
                return;
              }
              Navigator.of(context).pop<DeepResult>((
                open: last.open,
                seen: seen,
                answered: last.answered,
              ));
            },
          );
    });
  }

  @override
  void dispose() {
    _scan?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => SuDialog(
    title: 'Deep scan ${widget.ip}',
    actions: [
      SuButton(
        label: 'Cancel',
        kind: SuButtonKind.secondary,
        onPressed: () => Navigator.of(context).pop(),
      ),
      if (_scan == null)
        SuButton(label: 'Start', onPressed: _starting ? null : _start),
    ],
    child: _starting && _scan == null
        ? const ClipRect(child: SuProgressBar(label: 'Preparing...'))
        : _scan == null
        ? Text(
            'Checks ${deepTargets.length} ports on this address, on the network '
            'you are on now. Scan only devices you own or may test.',
          )
        : SuProgressBar(value: _progress, label: '$_count open so far'),
  );
}

/// Sends nothing until the user agrees.
class _CveDialog extends StatefulWidget {
  const _CveDialog(this.product);
  final Product product;

  @override
  State<_CveDialog> createState() => _CveDialogState();
}

class _CveDialogState extends State<_CveDialog> {
  Future<List<Cve>>? _result;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    final p = widget.product;
    return SuDialog(
      title: '${p.name} ${p.version}',
      actions: [
        SuButton(
          label: 'Close',
          kind: SuButtonKind.secondary,
          onPressed: () => Navigator.of(context).pop(),
        ),
        if (_result == null)
          SuButton(
            label: 'Ask NVD',
            onPressed: () => setState(() => _result = lookupCves(p)),
          ),
      ],
      child: _result == null
          ? const Text(
              'This sends the product name and version to nvd.nist.gov over '
              'the internet. No device addresses are sent.',
            )
          : FutureBuilder(
              future: _result,
              builder: (context, snapshot) {
                if (snapshot.hasError) {
                  return Text('Lookup failed: ${snapshot.error}');
                }
                final cves = snapshot.data;
                if (cves == null) return const ClipRect(child: SuProgressBar());
                return ConstrainedBox(
                  constraints: BoxConstraints(
                    maxHeight: MediaQuery.sizeOf(context).height * 0.4,
                  ),
                  child: ListView(
                    shrinkWrap: true,
                    children: [
                      Text(
                        '${cves.length} possible. Vendors often fix flaws '
                        'without changing the version, so verify each.',
                        style: SuType.subtle(c),
                      ),
                      for (final cve in cves.take(10))
                        Padding(
                          padding: const EdgeInsets.only(top: SuSpace.s3),
                          child: Text(
                            '${cve.id} · ${cve.score}\n${cve.summary}',
                            style: SuType.subtle(c),
                          ),
                        ),
                    ],
                  ),
                );
              },
            ),
    );
  }
}

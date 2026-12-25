import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'attack.dart';
import 'device_page.dart';
import 'dns_check.dart';
import 'extras_channel.dart';
import 'inventory.dart';
import 'port_audit_page.dart';
import 'report.dart';
import 'scanner.dart';
import 'tool_channel.dart';
import 'traffic_page.dart';

void _open(BuildContext context, Widget page) =>
    Navigator.of(context)
        .push<void>(PageRouteBuilder(pageBuilder: (_, _, _) => page));

/// A titled, scrolling page with a way back.
class SubPage extends StatelessWidget {
  const SubPage({
    super.key,
    required this.title,
    this.subtitle,
    required this.children,
  });

  final String title;
  final String? subtitle;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => ColoredBox(
    color: SuTheme.of(context).background,
    child: SafeArea(
      child: ListView(
        children: [
          SuPageHeader(
            title: title,
            subtitle: subtitle,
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
              children: children,
            ),
          ),
        ],
      ),
    ),
  );
}

class ToolsPage extends StatelessWidget {
  const ToolsPage({
    super.key,
    required this.network,
    required this.title,
    required this.onStopAccepting,
  });

  /// The network on screen, if any.
  final Network? network;
  final String title;
  final void Function(Device, int port) onStopAccepting;

  @override
  Widget build(BuildContext context) {
    final net = network;
    final saved = net != null && net.devices.isNotEmpty;
    return ListView(
      padding: const EdgeInsets.all(SuSpace.s4),
      children: [
        Text(
          saved ? title : 'Scan a network to see history and reports.',
          style: SuType.subtle(SuTheme.of(context)),
        ),
        SuListTile(
          title: 'DNS tampering check',
          subtitle: 'Is this network rewriting answers?',
          onTap: () => _open(context, const DnsPage()),
        ),
        SuListTile(
          title: 'Router port forwards',
          subtitle: 'What the internet can reach, through UPnP',
          onTap: () => _open(context, const PortAuditPage()),
        ),
        SuListTile(
          title: "This phone's DNS monitor",
          subtitle: 'Which server names your apps look up',
          onTap: () => _open(context, const TrafficPage()),
        ),
        const _LockSwitch(),
        if (saved) ...[
          SuListTile(
            title: 'Score and history',
            subtitle:
                '${securityScore(net)}/100 · ${net.events.length} changes',
            onTap: () => _open(context, HistoryPage(net, title)),
          ),
          SuListTile(
            title: 'Accepted risks',
            subtitle:
                '${net.devices.values.fold(0, (n, d) => n + d.accepted.length)} '
                'accepted on this network',
            onTap: () => _open(
              context,
              AcceptedPage(net, title, onStop: onStopAccepting),
            ),
          ),
          SuListTile(
            title: 'Share report',
            subtitle: 'Readable summary with fixes',
            onTap: () => share(
              'Subnetra report',
              textReport(net, title, DateTime.now()),
            ),
          ),
          SuListTile(
            title: 'Save as PDF',
            subtitle: 'The same report, to keep or print',
            onTap: () async {
              final saved = await savePdf(
                'subnetra-report.pdf',
                textReport(net, title, DateTime.now()),
              );
              if (saved != null && context.mounted) {
                showSuToast(
                  context,
                  saved ? 'PDF saved.' : 'Could not save the PDF.',
                  status: saved ? SuStatus.success : SuStatus.error,
                );
              }
            },
          ),
          SuListTile(
            title: 'Share as CSV',
            subtitle: 'One row per device, for a spreadsheet',
            onTap: () => share('subnetra.csv', csvReport(net)),
          ),
          Padding(
            padding: const EdgeInsets.only(top: SuSpace.s4),
            child: Text(
              'Reports describe your network and its weak points. Share them '
              'only with people who should know.',
              style: SuType.subtle(SuTheme.of(context)),
            ),
          ),
        ],
      ],
    );
  }
}

/// The optional app lock. Changing it needs an unlock, both ways.
class _LockSwitch extends StatefulWidget {
  const _LockSwitch();

  @override
  State<_LockSwitch> createState() => _LockSwitchState();
}

class _LockSwitchState extends State<_LockSwitch> {
  bool _on = false;

  @override
  void initState() {
    super.initState();
    lockEnabled().then((on) {
      if (mounted) setState(() => _on = on);
    });
  }

  Future<void> _change(bool on) async {
    if (!await lockAvailable()) {
      if (mounted) {
        showSuToast(
          context,
          'Set a screen lock on the phone first.',
          status: SuStatus.warning,
        );
      }
      return;
    }
    if (!await unlock()) return;
    await setLock(on);
    if (mounted) setState(() => _on = on);
  }

  @override
  Widget build(BuildContext context) => SuSwitchTile(
    label: 'Lock app with fingerprint or screen lock',
    value: _on,
    onChanged: _change,
  );
}

/// Every accepted port of a network, to look over now and then.
class AcceptedPage extends StatefulWidget {
  const AcceptedPage(
    this.network,
    this.title, {
    super.key,
    required this.onStop,
  });

  final Network network;
  final String title;
  final void Function(Device, int port) onStop;

  @override
  State<AcceptedPage> createState() => _AcceptedPageState();
}

class _AcceptedPageState extends State<AcceptedPage> {
  @override
  Widget build(BuildContext context) {
    final accepted = [
      for (final d in widget.network.sorted)
        for (final port in d.accepted) (d, port),
    ];
    return SubPage(
      title: 'Accepted risks',
      subtitle: widget.title,
      children: [
        if (accepted.isEmpty)
          const Text(
            'Nothing accepted. To accept a risk, open a device and choose '
            'Accept risk under a port.',
          ),
        for (final (d, port) in accepted)
          SuListTile(
            title: '${d.label ?? d.ip} · ${portName(port)}',
            subtitle: [
              if (!d.openPorts.contains(port)) 'Not open now.',
              portInfo(port)?.advice ?? '',
            ].join(' '),
            trailing: SuIconButton(
              icon: LucideIcons.undo2,
              semanticLabel: 'Stop accepting',
              onPressed: () => setState(() => widget.onStop(d, port)),
            ),
          ),
      ],
    );
  }
}

class HistoryPage extends StatelessWidget {
  const HistoryPage(this.network, this.title, {super.key});

  final Network network;
  final String title;

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    String when(DateTime t) => t.toString().substring(0, 16);
    return SubPage(
      title: 'Score and history',
      subtitle: title,
      children: [
        Text('${securityScore(network)}/100', style: SuType.display(c)),
        Text(
          'Starts at 100. High-risk ports cost 10, medium 3, each untrusted '
          'device or certificate finding 2. Accepted ports cost nothing.',
          style: SuType.subtle(c),
        ),
        const SizedBox(height: SuSpace.s4),
        Text('Trend', style: SuType.heading(c)),
        if (network.scores.isEmpty)
          Text('No full scan yet.', style: SuType.body(c)),
        for (final s in network.scores.reversed.take(10))
          Padding(
            padding: const EdgeInsets.only(top: SuSpace.s2),
            child: SuProgressBar(
              value: s.score / 100,
              label: '${when(s.at)} · ${s.score}',
            ),
          ),
        const SizedBox(height: SuSpace.s5),
        Text('Changes', style: SuType.heading(c)),
        if (network.events.isEmpty)
          Text('Nothing has changed yet.', style: SuType.body(c)),
        for (final e in network.events.reversed)
          SuListTile(title: e.text, subtitle: when(e.at)),
      ],
    );
  }
}

class DnsPage extends StatefulWidget {
  const DnsPage({super.key});

  @override
  State<DnsPage> createState() => _DnsPageState();
}

class _DnsPageState extends State<DnsPage> {
  Future<List<DnsResult>>? _result;

  @override
  Widget build(BuildContext context) => SubPage(
    title: 'DNS tampering check',
    children: [
      const Text(
        'Looks up three public DNS services and one made-up name through this '
        'network\'s DNS, and compares the answers with what they must be. '
        'Those names are all that is sent.',
      ),
      const SizedBox(height: SuSpace.s4),
      SuButton(
        label: 'Check now',
        icon: LucideIcons.search,
        onPressed: () => setState(() => _result = checkDns()),
      ),
      const SizedBox(height: SuSpace.s4),
      if (_result != null)
        FutureBuilder(
          future: _result,
          builder: (context, snapshot) {
            final results = snapshot.data;
            if (snapshot.connectionState != ConnectionState.done ||
                results == null) {
              return const ClipRect(
                child: SuProgressBar(label: 'Looking up...'),
              );
            }
            final bad = results.where((r) => !r.ok).length;
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SuNotification(
                  status: bad == 0 ? SuStatus.success : SuStatus.warning,
                  title: bad == 0
                      ? 'No tampering seen'
                      : '$bad check(s) failed',
                  message: bad == 0
                      ? 'This does not prove every name is answered honestly.'
                      : 'A filter, a captive portal or an attacker can cause '
                            'this (${tamperingTechnique.id}).',
                ),
                for (final r in results)
                  SuListTile(title: r.name, subtitle: r.detail),
              ],
            );
          },
        ),
    ],
  );
}

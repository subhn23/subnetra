import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'tool_channel.dart';
import 'tools_page.dart';

/// Which names this phone looks up while the monitor is on.
class TrafficPage extends StatefulWidget {
  const TrafficPage({super.key});

  @override
  State<TrafficPage> createState() => _TrafficPageState();
}

class _TrafficPageState extends State<TrafficPage> {
  Timer? _timer;
  MonitorStatus _status = (running: false, names: const {});
  String? _problem;

  @override
  void initState() {
    super.initState();
    _refresh();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _refresh());
  }

  Future<void> _refresh() async {
    final status = await monitorStatus();
    if (mounted) setState(() => _status = status);
  }

  Future<void> _toggle() async {
    String? problem;
    if (_status.running) {
      await stopMonitor();
    } else {
      problem = await startMonitor();
    }
    if (!mounted) return;
    setState(() => _problem = problem);
    await _refresh();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final names = _status.names.entries.toList()
      ..sort((a, b) => b.value.compareTo(a.value));
    return SubPage(
      title: 'DNS monitor',
      subtitle: _status.running ? 'Running' : 'Off',
      children: [
        const Text(
          'Uses a local VPN that carries only DNS lookups, so you can see which '
          'server names this phone asks for. The list stays in memory on the '
          'phone. It cannot see page contents, which app asked, or apps that '
          'use their own encrypted DNS. It replaces any other VPN while on, '
          'and stops if the Wi-Fi drops.',
        ),
        const SizedBox(height: SuSpace.s4),
        SuButton(
          label: _status.running ? 'Stop monitor' : 'Start monitor',
          icon: _status.running ? LucideIcons.square : LucideIcons.play,
          onPressed: _toggle,
        ),
        if (_problem != null)
          SuNotification(status: SuStatus.error, title: _problem!),
        const SizedBox(height: SuSpace.s3),
        Text('${names.length} names'),
        for (final e in names)
          SuListTile(title: e.key, subtitle: '${e.value} lookup(s)'),
      ],
    );
  }
}

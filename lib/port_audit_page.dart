import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'netinfo.dart';
import 'port_audit.dart';
import 'scanner.dart';

/// What the router lets in from the internet, as far as UPnP shows it.
class PortAuditPage extends StatefulWidget {
  const PortAuditPage({super.key});

  @override
  State<PortAuditPage> createState() => _PortAuditPageState();
}

class _PortAuditPageState extends State<PortAuditPage> {
  late Future<Audit?> _result = _run();

  /// Null if the router does not answer UPnP.
  Future<Audit?> _run() async {
    // Without Wi-Fi the request could go to someone else's router.
    final route = await localIp() == null ? null : await currentRoute();
    if (route == null || route.gateway.isEmpty) {
      throw 'Connect to Wi-Fi or Ethernet first.';
    }
    final router = await findRouter(route.gateway);
    return router == null ? null : readForwards(router);
  }

  @override
  Widget build(BuildContext context) {
    final c = SuTheme.of(context);
    return ColoredBox(
      color: c.background,
      child: SafeArea(
        child: ListView(
          children: [
            SuPageHeader(
              title: 'Router port forwards',
              subtitle: 'Read through UPnP. Nothing is changed.',
              leading: SuIconButton(
                icon: LucideIcons.arrowLeft,
                semanticLabel: 'Back',
                onPressed: () => Navigator.of(context).pop(),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(SuSpace.s4),
              child: FutureBuilder(
                future: _result,
                builder: (context, snapshot) {
                  if (snapshot.connectionState != ConnectionState.done) {
                    return const ClipRect(
                      child: SuProgressBar(label: 'Asking the router...'),
                    );
                  }
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (snapshot.hasError)
                        SuNotification(
                          status: SuStatus.error,
                          title: 'Could not audit',
                          message: '${snapshot.error}',
                        )
                      else
                        ..._report(c, snapshot.data),
                      const SizedBox(height: SuSpace.s4),
                      SuButton(
                        label: 'Check again',
                        kind: SuButtonKind.tertiary,
                        icon: LucideIcons.refreshCw,
                        onPressed: () => setState(() => _result = _run()),
                      ),
                    ],
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }

  List<Widget> _report(SuColors c, Audit? audit) {
    if (audit == null) {
      return const [
        SuNotification(
          title: 'No UPnP answer from the router',
          message:
              'UPnP is probably off, which is safer: apps cannot open ports by '
              'themselves. Forwards set by hand cannot be seen from here, so '
              'check the router\'s admin page.',
        ),
      ];
    }
    final ip = audit.externalIp;
    return [
      if (ip != null)
        Text(
          'Internet address $ip'
          '${behindAnotherNat(ip) ? '\nThis is not a public address. Your provider likely shares one, so these forwards may not be reachable.' : ''}',
          style: SuType.subtle(c),
        ),
      const SizedBox(height: SuSpace.s3),
      if (audit.forwards.isEmpty)
        const SuNotification(
          status: SuStatus.success,
          title: 'No forwards listed',
          message:
              'Some routers leave out forwards set by hand, so check the admin '
              'page too.',
        )
      else
        SuNotification(
          status: SuStatus.warning,
          title: '${audit.forwards.length} forward(s) listed',
          message:
              'Each lets the internet reach a device. Remove any you do not '
              'recognise in the router\'s settings.',
        ),
      for (final f in audit.forwards)
        Padding(
          padding: const EdgeInsets.only(top: SuSpace.s4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                '${f.protocol} ${f.externalPort} → '
                '${f.internalIp}:${f.internalPort}',
                style: SuType.code(c),
              ),
              Text(
                [
                  if (f.description.isNotEmpty) f.description,
                  if (!f.enabled) 'disabled',
                ].join(' · '),
                style: SuType.subtle(c),
              ),
              if (portInfo(f.internalPort) case final info?)
                if (info.risk != Risk.info)
                  Text(
                    '${info.service}: ${info.advice}',
                    style: SuType.body(c).copyWith(
                      color: info.risk == Risk.high ? c.negative : c.notice,
                    ),
                  ),
            ],
          ),
        ),
    ];
  }
}

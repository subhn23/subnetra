import 'inventory.dart';
import 'netinfo.dart';

typedef TwinWarning = ({String title, String message, bool weaker});

/// How hard the advertised security is to get past. Higher is better.
int securityLevel(String capabilities) {
  final c = capabilities.toUpperCase();
  if (c.contains('SAE')) return 4;
  if (c.contains('WPA2') || c.contains('RSN-PSK') || c.contains('RSN-EAP')) {
    return 3;
  }
  if (c.contains('WPA-')) return 2;
  if (c.contains('WEP') || c.contains('OWE')) return 1;
  return 0;
}

/// Compares the connected Wi-Fi with earlier scans under the same name. Null if
/// it looks as before, or the name has not been seen.
TwinWarning? checkTwin(Inventory inventory, Wifi wifi) {
  final known = inventory.withSsid(wifi.ssid);
  if (known.isEmpty) return null;
  final capabilities = wifi.capabilities;
  final levels = [
    for (final net in known)
      if (net.security != null) net.security!,
  ];
  if (capabilities != null &&
      levels.isNotEmpty &&
      securityLevel(capabilities) < levels.reduce((a, b) => a > b ? a : b)) {
    return (
      title: '"${wifi.ssid}" has weaker security than before',
      message:
          'It may be a fake access point using a name you know. Do not sign in '
          'to anything until you have checked.',
      weaker: true,
    );
  }
  if (known.any((net) => net.bssids.contains(wifi.bssid))) return null;
  return (
    title: 'New access point for "${wifi.ssid}"',
    message:
        'Normal after adding a router or mesh node, or on another band. '
        'Unexpected in a place that has not changed.',
    weaker: false,
  );
}

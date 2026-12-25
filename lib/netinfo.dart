import 'dart:io';

import 'package:flutter/services.dart';

import 'linux_net.dart';

const _channel = MethodChannel('subnetra/network');

/// The default gateway and DNS servers Android is using.
typedef Route = ({String gateway, List<String> dns});

Future<Route?> currentRoute() async {
  try {
    final map = await _channel.invokeMapMethod<String, Object?>('route');
    if (map == null) return null;
    return (
      gateway: map['gateway'] as String? ?? '',
      dns: (map['dns'] as List).cast<String>()..sort(),
    );
  } on MissingPluginException {
    // Not Android: Linux reads its own routing table.
    return Platform.isLinux ? linuxRoute() : null;
  }
}

/// The connected Wi-Fi.
typedef Wifi = ({String ssid, String bssid, String? capabilities});

/// Null unless location was already allowed. Never asks.
Future<Wifi?> currentWifi() async {
  try {
    final map = await _channel.invokeMapMethod<String, String?>('current');
    if (map == null) return null;
    return (
      ssid: map['ssid']!,
      bssid: map['bssid']!,
      capabilities: map['capabilities'],
    );
  } on MissingPluginException {
    return null;
  }
}

/// Security of the connected Wi-Fi. Asks for location permission, which
/// Android requires for this. Returns null if it cannot be read.
Future<String?> wifiCapabilities() async {
  try {
    return await _channel.invokeMethod<String>('wifi');
  } on MissingPluginException {
    return null;
  }
}

/// Turns Android's capability text, such as `[WPA2-PSK-CCMP][WPS][ESS]`, into
/// advice.
List<String> wifiAdvice(String capabilities) {
  final c = capabilities.toUpperCase();
  final wpa3 = c.contains('SAE') || c.contains('OWE');
  final wpa2 = c.contains('WPA2') || c.contains('RSN');
  return [
    if (c.contains('WEP'))
      'WEP is broken. Switch the router to WPA2 or WPA3.'
    else if (!wpa3 && !wpa2 && c.contains('WPA-'))
      'Only the old WPA standard. Switch to WPA2 or WPA3.'
    else if (!wpa3 && !wpa2)
      'Open network: traffic is not encrypted over the air.'
    else if (wpa3)
      'Uses WPA3 or enhanced open. Good.'
    else
      'Uses WPA2. Use a long passphrase, or WPA3 if the router has it.',
    if (c.contains('TKIP')) 'TKIP is enabled. Use AES (CCMP) only.',
    if (c.contains('[WPS')) 'WPS is on. Turn it off in the router.',
  ];
}

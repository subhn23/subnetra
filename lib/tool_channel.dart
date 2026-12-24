import 'package:flutter/services.dart';

const _channel = MethodChannel('subnetra/tools');

/// Hands text to whichever app the user picks.
Future<void> share(String subject, String text) async {
  try {
    await _channel.invokeMethod<void>('share', {
      'subject': subject,
      'text': text,
    });
  } on MissingPluginException {
    // Not running on Android.
  }
}

/// Starts the DNS monitor, asking permission first. Returns why it did not.
Future<String?> startMonitor() async {
  try {
    return await _channel.invokeMethod<String>('start');
  } on MissingPluginException {
    return 'Only available on Android.';
  }
}

Future<void> stopMonitor() => _channel.invokeMethod<void>('stop');

typedef MonitorStatus = ({bool running, Map<String, int> names});

Future<MonitorStatus> monitorStatus() async {
  try {
    final map = await _channel.invokeMapMethod<String, Object?>('status');
    return (
      running: map!['running'] as bool,
      names: (map['names'] as Map).cast<String, int>(),
    );
  } on MissingPluginException {
    return (running: false, names: <String, int>{});
  }
}

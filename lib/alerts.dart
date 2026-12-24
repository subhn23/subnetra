import 'package:flutter/services.dart';

const _channel = MethodChannel('subnetra/alerts');

/// Asks for notification permission (Android 13+).
Future<void> prepareAlerts() => _call('prepare');

Future<void> notify(String title, String text) =>
    _call('show', {'title': title, 'text': text});

Future<void> _call(String method, [Object? args]) async {
  try {
    await _channel.invokeMethod<void>(method, args);
  } on MissingPluginException {
    // Not running on Android, as in tests. The in-app alert still shows.
  }
}

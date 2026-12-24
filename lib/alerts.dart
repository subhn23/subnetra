import 'package:flutter/services.dart';

const _channel = MethodChannel('subnetra/alerts');

/// Asks for notification permission (Android 13+).
Future<void> prepareAlerts() => _call('prepare');

Future<void> notify(String title, String text) =>
    _call('show', {'title': title, 'text': text});

const _job = MethodChannel('subnetra/job');

/// Turns the hourly background scan on or off.
Future<void> schedule(bool on) => _jobCall('schedule', on);

/// Keeps a scheduled scan from running while the screen is scanning.
Future<void> setScanning(bool on) => _jobCall('scanning', on);

/// Tells Android the background scan is over.
Future<void> jobDone() => _jobCall('done', null);

Future<void> _jobCall(String method, Object? args) async {
  try {
    await _job.invokeMethod<void>(method, args);
  } on MissingPluginException {
    // Not running on Android.
  }
}

Future<void> _call(String method, [Object? args]) async {
  try {
    await _channel.invokeMethod<void>(method, args);
  } on MissingPluginException {
    // Not running on Android, as in tests. The in-app alert still shows.
  }
}

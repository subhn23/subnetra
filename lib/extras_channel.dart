import 'dart:io';

import 'package:flutter/services.dart';

import 'linux_net.dart';
import 'scanner.dart' show localIp;

const _channel = MethodChannel('subnetra/extras');
const _network = MethodChannel('subnetra/network');

Future<T?> _ask<T>(String method, [Object? args]) async {
  try {
    return await _channel.invokeMethod<T>(method, args);
  } on MissingPluginException {
    // Not running on Android.
    return null;
  }
}

/// The size of the phone's own subnet, such as 24.
Future<int?> currentPrefix() async {
  try {
    return await _network.invokeMethod<int>('prefix');
  } on MissingPluginException {
    if (!Platform.isLinux) return null;
    final ip = await localIp();
    return ip == null ? null : linuxPrefix(ip);
  }
}

/// Opens a web address in the browser. False if nothing could.
Future<bool> openWeb(String url) async =>
    await _ask<bool>('open', url) ?? false;

/// True once saved, false if it failed, null if the user backed out.
Future<bool?> savePdf(String name, String text) =>
    _ask<bool>('pdf', {'name': name, 'text': text});

Future<bool> lockEnabled() async => await _ask<bool>('lockEnabled') ?? false;

/// False if the phone has no screen lock to ask for.
Future<bool> lockAvailable() async =>
    await _ask<bool>('lockAvailable') ?? false;

Future<void> setLock(bool on) => _ask<void>('setLock', on);

Future<bool> unlock() async => await _ask<bool>('unlock') ?? false;

/// What the home screen widget shows.
Future<void> updateWidget(int high, int medium, String about) =>
    _ask<void>('widget', {'high': high, 'medium': medium, 'about': about});

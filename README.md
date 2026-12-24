# <img src="docs/icon.png" width="48" alt=""> Subnetra

*subnet* + *netra* (eye): an Android app that finds the devices on your network
and points out risky open ports. A blue-team learning project, built with
Flutter and [Sutra UI](https://github.com/subhn23/sutra_ui).

**Scan only networks you own or have written permission to test.**

## Features
- Device discovery on a private `/24`, using ping and TCP connections
- Checks 18 common ports and suggests how to close risky ones
- Pick another private subnet that your router can reach
- Find subnets by probing common gateway addresses
- Results saved on the phone, with a trusted-device list
- Alerts, in the app and as a notification, for devices not seen before and
  for ports newly opened on known ones
- Your own label for each device

Nothing is uploaded: results stay in the app's private storage.

## Limits
- Scans run only while you start them; there is no background monitoring.
- Android hides MAC addresses, so devices are remembered by subnet and IP.
  A changed DHCP lease can look like a new device, and a device that takes a
  trusted address goes unnoticed unless its reverse DNS name differs.
- Two different networks using the same subnet share one saved list.
- Devices that ignore ping and every checked port are not found.
- Service names come from port numbers; versions are not detected.

## Build
Needs Flutter 3.47 or newer and the Android SDK.

```bash
flutter pub get
flutter test
flutter run
```

Regenerate the icons with `flutter test tool/make_icons_test.dart`.

## Licence
[MIT](LICENSE)

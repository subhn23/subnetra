import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'inventory.dart';

enum DeviceType {
  phone('Phone', LucideIcons.smartphone),
  router('Router', LucideIcons.router),
  printer('Printer', LucideIcons.printer),
  camera('Camera', LucideIcons.cctv),
  computer('Computer', LucideIcons.laptop),
  storage('Network storage', LucideIcons.hardDrive),
  tv('TV or cast device', LucideIcons.tv),
  speaker('Speaker', LucideIcons.speaker),
  unknown('Unknown type', LucideIcons.monitorSmartphone);

  const DeviceType(this.label, this.icon);
  final String label;
  final IconData icon;
}

/// A guess from what the device announces, its open ports and its hostname.
/// Any of them can be missing or misleading.
DeviceType typeOf(Device d, {bool isSelf = false, bool isGateway = false}) {
  // The user's own choice beats any guess.
  final chosen = DeviceType.values.asNameMap()[d.kind];
  if (chosen != null) return chosen;
  if (isSelf) return DeviceType.phone;
  if (isGateway) return DeviceType.router;
  final name = (d.name ?? '').toLowerCase();
  final announced = d.services.join('\n').toLowerCase();
  bool says(List<String> words) => words.any(announced.contains);
  bool called(List<String> words) => words.any(name.contains);
  bool open(int port) => d.openPorts.contains(port);

  if (says(['_ipp.', '_ipps.', '_printer.', '_pdl-datastream.']) ||
      called(['printer'])) {
    return DeviceType.printer;
  }
  if (open(554) || says(['_rtsp.'])) return DeviceType.camera;
  if (open(62078) || called(['iphone', 'ipad', 'android', 'galaxy'])) {
    return DeviceType.phone;
  }
  // Before TVs: Macs announce AirPlay too.
  if (called(['macbook', 'imac', 'laptop', 'desktop'])) {
    return DeviceType.computer;
  }
  // Before computers: storage boxes share files over SMB too.
  if (says(['_adisk.']) || called(['nas', 'diskstation'])) {
    return DeviceType.storage;
  }
  if (says(['_googlecast.', '_androidtvremote', '_amzn-wplay.'])) {
    return DeviceType.tv;
  }
  if (says(['_sonos.'])) return DeviceType.speaker;
  if (open(3389) || open(445) || says(['_workstation.', '_smb.'])) {
    return DeviceType.computer;
  }
  if (says(['_airplay.'])) return DeviceType.tv;
  if (says(['_raop.'])) return DeviceType.speaker;
  // Last resort: a maker that sells one kind of device. Only present when the
  // device named its maker or model, or the PC could read its MAC address.
  if (says(['hikvision', 'dahua', 'reolink', 'axis communications'])) {
    return DeviceType.camera;
  }
  if (says(['brother industries', 'lexmark', 'kyocera', 'epson', 'xerox'])) {
    return DeviceType.printer;
  }
  if (says(['synology', 'qnap', 'western digital'])) return DeviceType.storage;
  if (says(['sonos'])) return DeviceType.speaker;
  return DeviceType.unknown;
}

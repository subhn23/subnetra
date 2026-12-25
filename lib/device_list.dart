import 'device_type.dart';
import 'inventory.dart';
import 'scanner.dart';

enum DeviceSort {
  address('Address'),
  risk('Risk'),
  newest('Newest');

  const DeviceSort(this.label);
  final String label;
}

/// True if [query] is part of the label, hostname, address, type or an open
/// port's number or service.
bool matchesQuery(Device d, DeviceType type, String query) {
  final wanted = query.trim().toLowerCase();
  return wanted.isEmpty ||
      [
        d.label,
        d.name,
        d.ip,
        if (type != DeviceType.unknown) type.label,
        for (final port in d.openPorts) '$port ${ports[port]?.service ?? ''}',
      ].any((text) => text?.toLowerCase().contains(wanted) ?? false);
}

/// Sorts a list that is already in address order, which breaks ties.
List<Device> sortDevices(List<Device> byAddress, DeviceSort sort) {
  if (sort == DeviceSort.address) return byAddress;
  int compare(Device a, Device b) => sort == DeviceSort.risk
      ? riskOf(b.openPorts).index - riskOf(a.openPorts).index
      : b.firstSeen.compareTo(a.firstSeen);
  // List.sort is not stable, so the position settles equal devices.
  final indexed = byAddress.indexed.toList()
    ..sort((a, b) {
      final by = compare(a.$2, b.$2);
      return by != 0 ? by : a.$1 - b.$1;
    });
  return [for (final (_, d) in indexed) d];
}

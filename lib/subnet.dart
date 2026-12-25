/// A subnet is named by its first three numbers when it is a /24, as lists
/// saved by earlier versions are, and by `address/size` otherwise.
library;

import 'scanner.dart';

/// Sizes offered. Anything larger than a /22 takes too long on a phone.
const subnetSizes = [22, 23, 24, 25, 26, 27, 28, 29, 30];

int _toNumber(String ip) =>
    ip.split('.').fold(0, (sum, octet) => sum * 256 + int.parse(octet));

String _toAddress(int n) =>
    [24, 16, 8, 0].map((shift) => (n >> shift) & 255).join('.');

/// Number of addresses in a subnet of [bits].
int _span(int bits) => 1 << (32 - bits);

/// Reads `192.168.2`, `192.168.2.7` or `192.168.2.0/24` as the subnet of size
/// [bits] around that address. A size written after `/` wins. Null if it is
/// not private or the size is not offered.
String? parseSubnet(String input, [int bits = 24]) {
  var text = input.trim();
  var size = bits;
  final slash = text.indexOf('/');
  if (slash >= 0) {
    size = int.tryParse(text.substring(slash + 1)) ?? 0;
    text = text.substring(0, slash);
  }
  if (!subnetSizes.contains(size)) return null;
  if (text.split('.').length == 3) text = '$text.0';
  final octets = text.split('.').map(int.tryParse).toList();
  if (octets.length != 4 || octets.any((o) => o == null || o < 0 || o > 255)) {
    return null;
  }
  if (!isPrivateIPv4(text)) return null;
  final number = _toNumber(octets.join('.'));
  final base = _toAddress(number - number % _span(size));
  return size == 24 ? prefixOf(base) : '$base/$size';
}

int bitsOf(String subnet) {
  final slash = subnet.indexOf('/');
  return slash < 0 ? 24 : int.parse(subnet.substring(slash + 1));
}

/// What to put in the address field: the size is chosen beside it.
String addressOf(String subnet) => subnet.split('/').first;

String cidrOf(String subnet) => subnet.contains('/') ? subnet : '$subnet.0/24';

int _baseOf(String subnet) {
  final address = addressOf(subnet);
  return _toNumber(subnet.contains('/') ? address : '$address.0');
}

/// Every usable address, without the network and broadcast ones.
List<String> hostsOf(String subnet) {
  final base = _baseOf(subnet);
  return [
    for (var i = 1; i < _span(bitsOf(subnet)) - 1; i++) _toAddress(base + i),
  ];
}

/// The first and last addresses of the /24 or larger range holding [subnet].
/// No device can have either.
List<String> decoysOf(String subnet) {
  final bits = bitsOf(subnet) < 24 ? bitsOf(subnet) : 24;
  final base = _baseOf(subnet) - _baseOf(subnet) % _span(bits);
  return [_toAddress(base), _toAddress(base + _span(bits) - 1)];
}

bool inSubnet(String ip, String subnet) {
  final offset = _toNumber(ip) - _baseOf(subnet);
  return offset >= 0 && offset < _span(bitsOf(subnet));
}

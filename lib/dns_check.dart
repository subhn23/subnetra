import 'dart:async';
import 'dart:io';
import 'dart:math';

/// Names whose addresses are fixed and published by their owners, so any other
/// answer means something on the way changed it.
const knownAnswers = <String, List<String>>{
  'dns.google': ['8.8.8.8', '8.8.4.4'],
  'one.one.one.one': ['1.1.1.1', '1.0.0.1'],
  'dns.quad9.net': ['9.9.9.9', '149.112.112.112'],
};

typedef DnsResult = ({String name, bool ok, String detail});

/// Null means the name does not resolve.
typedef Resolve = Future<List<String>?> Function(String name);

Future<List<String>?> systemResolve(String name) async {
  try {
    final found = await InternetAddress.lookup(
      name,
      type: InternetAddressType.IPv4,
    ).timeout(const Duration(seconds: 5));
    return [for (final a in found) a.address];
  } on SocketException {
    return null;
  } on TimeoutException {
    return null;
  }
}

Future<List<DnsResult>> checkDns({
  Resolve resolve = systemResolve,
  Random? random,
}) async {
  final results = <DnsResult>[];
  var answered = false;
  for (final MapEntry(:key, :value) in knownAnswers.entries) {
    final found = await resolve(key);
    answered = answered || found != null;
    final ok = found != null && found.every(value.contains);
    results.add((
      name: key,
      ok: ok,
      detail: found == null
          ? 'No answer. It may be blocked, or you are offline.'
          : ok
          ? 'Answered correctly.'
          : 'Wrong address: ${found.join(', ')}. DNS is being rewritten.',
    ));
  }
  // A name nobody owns must not resolve. Only meaningful if DNS works at all.
  if (answered) {
    final r = random ?? Random.secure();
    final name =
        '${String.fromCharCodes([for (var i = 0; i < 20; i++) 97 + r.nextInt(26)])}.com';
    final found = await resolve(name);
    results.add((
      name: 'A made-up name',
      ok: found == null,
      detail: found == null
          ? 'Correctly reported as not existing.'
          : 'Resolved to ${found.join(', ')}. Something redirects unknown names.',
    ));
  }
  return results;
}
